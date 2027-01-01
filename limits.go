package main

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// fillCS заполняет поля лимитов в clientStatus из Client (вызывается под n.mu).
func fillCS(cs *clientStatus, c *Client) {
	cs.Name = c.Name
	cs.IP = c.IP
	cs.Config = c.PrivKey != ""
	cs.Created = c.Created
	cs.LimitType = c.LimitType
	cs.LimitBytes = c.LimitBytes
	cs.ExpiresAt = c.ExpiresAt
	cs.TotalBytes = c.TotalBytes
	cs.MonthBytes = c.MonthBytes
	cs.LimitBlocked = c.LimitBlocked
	cs.RateDown = c.RateDown
	cs.RateUp = c.RateUp
}

// usageOf возвращает расход, по которому проверяется лимит объёма.
func (c *Client) usageOf() int64 {
	switch c.LimitType {
	case "month":
		return c.MonthBytes
	case "total":
		return c.TotalBytes
	}
	return 0
}

// accountOnce снимает счётчики awg show dump и копит дельты в клиентах БД.
// Дельта учитывает сброс счётчика: если счётчик стал меньше предыдущего,
// весь новый счётчик считается дельтой. Возвращает ключи клиентов для
// автоблока/автовключения и сигнатуру лимитов скорости.
func (n *Node) accountOnce() (toBlock, toEnable []string, changed bool, shapeSig string) {
	rt := n.runtimePeers() // до мьютекса: exec может быть долгим
	now := time.Now()
	mk := now.Format("2006-01")

	n.mu.Lock()
	defer n.mu.Unlock()
	defer func() {
		if changed {
			n.saveDBLocked()
		}
	}()

	for pk, c := range n.clients {
		if c.MonthKey != mk {
			c.MonthKey = mk
			c.MonthBytes = 0
			changed = true
			if c.LimitBlocked && c.LimitType == "month" {
				c.LimitBlocked = false
				toEnable = append(toEnable, pk)
			}
		}
		ps, ok := rt[pk]
		if !ok {
			c.seen = false
			continue
		}
		if c.seen {
			var d int64
			if ps.Rx >= int64(c.lastRx) {
				d += ps.Rx - int64(c.lastRx)
			} else {
				d += ps.Rx
			}
			if ps.Tx >= int64(c.lastTx) {
				d += ps.Tx - int64(c.lastTx)
			} else {
				d += ps.Tx
			}
			if d > 0 {
				c.TotalBytes += d
				c.MonthBytes += d
				changed = true
			}
		}
		c.lastRx, c.lastTx, c.seen = uint64(ps.Rx), uint64(ps.Tx), true

		if !c.Enabled {
			continue
		}
		exceeded := c.LimitBytes > 0 && c.usageOf() >= c.LimitBytes
		expired := c.ExpiresAt > 0 && now.Unix() >= c.ExpiresAt
		if exceeded || expired {
			toBlock = append(toBlock, pk)
			if exceeded {
				c.LimitBlocked = true
				changed = true
			}
		}
	}

	var sb strings.Builder
	type rc struct {
		ip       string
		down, up int
	}
	var rates []rc
	for _, c := range n.clients {
		if (c.RateDown > 0 || c.RateUp > 0) && c.IP != "" {
			rates = append(rates, rc{c.IP, c.RateDown, c.RateUp})
		}
	}
	sort.Slice(rates, func(i, j int) bool { return rates[i].ip < rates[j].ip })
	for _, r := range rates {
		fmt.Fprintf(&sb, "%s:%d/%d;", r.ip, r.down, r.up)
	}
	return toBlock, toEnable, changed, sb.String()
}

// accountLoop — фоновый цикл учёта трафика и применения лимитов объёма/срока.
func (n *Node) accountLoop() {
	for {
		toBlock, toEnable, _, sig := n.accountOnce()
		n.mu.Lock()
		for _, pk := range toBlock {
			if c := n.clients[pk]; c != nil && !c.Enabled {
				// уже выключен другим путём, флаг не нужен
				c.LimitBlocked = false
			}
		}
		n.saveDBLocked()
		n.mu.Unlock()

		for _, pk := range toEnable {
			if err := n.setEnabled(pk, true); err == nil {
				audit("[%s] месячный лимит сброшен: клиент %s включён автоматически", n.ID, pk)
			}
		}
		for _, pk := range toBlock {
			n.mu.Lock()
			c := n.clients[pk]
			lb := c != nil && c.LimitBlocked
			n.mu.Unlock()
			if err := n.setEnabled(pk, false); err == nil {
				if lb {
					n.mu.Lock()
					if cc := n.clients[pk]; cc != nil {
						cc.LimitBlocked = true
						n.saveDBLocked()
					}
					n.mu.Unlock()
				}
				audit("[%s] автоблок клиента %s (превышение лимита или истёк срок)", n.ID, pk)
			}
		}
		n.shapeTick(sig)
		time.Sleep(10 * time.Second)
	}
}

// shapeTick отслеживает изменение лимитов скорости и периодически
// переприменяет их (tc слетает при пересоздании интерфейса контейнера).
var (
	shapeLastSig  = map[string]string{}
	shapeLastAt   = map[string]time.Time{}
	shapeTickMu   sync.Mutex
	shapeErrShown = map[string]bool{}
)

func (n *Node) shapeTick(sig string) {
	shapeTickMu.Lock()
	defer shapeTickMu.Unlock()
	if sig == "" && shapeLastSig[n.ID] == "" {
		return // лимитов нет и не ставили — не трогаем tc вовсе
	}
	if sig == shapeLastSig[n.ID] && time.Since(shapeLastAt[n.ID]) < 30*time.Second {
		return
	}
	if err := n.applyShaping(); err != nil {
		if !shapeErrShown[n.ID] {
			shapeErrShown[n.ID] = true
			audit("[%s] ограничение скорости не применяется: %v", n.ID, err)
		}
		shapeLastAt[n.ID] = time.Now() // не чаще одной попытки в 30 сек при ошибке
		return
	}
	shapeLastSig[n.ID] = sig
	shapeLastAt[n.ID] = time.Now()
	delete(shapeErrShown, n.ID)
}

// applyShaping строит дерево tc: HTB на выход awg (лимит исходящего к
// клиенту) и police на ingress (лимит входящего от клиента).
func (n *Node) applyShaping() error {
	iface := strings.TrimSuffix(filepath.Base(n.confPath()), ".conf")
	var sb strings.Builder
	sb.WriteString("tc qdisc del dev " + iface + " root 2>/dev/null || true; ")
	sb.WriteString("tc qdisc del dev " + iface + " ingress 2>/dev/null || true; ")

	n.mu.Lock()
	type entry struct {
		ip       string
		down, up int
	}
	var ents []entry
	for _, c := range n.clients {
		if (c.RateDown > 0 || c.RateUp > 0) && c.IP != "" {
			ents = append(ents, entry{c.IP, c.RateDown, c.RateUp})
		}
	}
	n.mu.Unlock()

	if len(ents) > 0 {
		sort.Slice(ents, func(i, j int) bool { return ents[i].ip < ents[j].ip })
		sb.WriteString(fmt.Sprintf("tc qdisc add dev %s root handle 1: htb default 9999 || exit 1; ", iface))
		sb.WriteString(fmt.Sprintf("tc class add dev %s parent 1: classid 1:1 htb rate 10000mbit ceil 10000mbit || exit 1; ", iface))
		sb.WriteString(fmt.Sprintf("tc class add dev %s parent 1: classid 1:9999 htb rate 10000mbit ceil 10000mbit || exit 1; ", iface))
		hasUp := false
		for i, e := range ents {
			m := 10 + i
			if e.down > 0 {
				sb.WriteString(fmt.Sprintf("tc class add dev %s parent 1: classid 1:%d htb rate %dmbit ceil %dmbit || exit 1; ", iface, m, e.down, e.down))
				sb.WriteString(fmt.Sprintf("tc filter add dev %s parent 1: protocol ip prio 1 u32 match ip dst %s/32 flowid 1:%d || exit 1; ", iface, e.ip, m))
			}
			if e.up > 0 {
				hasUp = true
			}
		}
		if hasUp {
			sb.WriteString(fmt.Sprintf("tc qdisc add dev %s handle ffff: ingress || exit 1; ", iface))
			for _, e := range ents {
				if e.up > 0 {
					burst := uint64(e.up)*250000 + 65536
					sb.WriteString(fmt.Sprintf("tc filter add dev %s parent ffff: protocol ip u32 match ip src %s/32 police rate %dmbit burst %d drop || exit 1; ", iface, e.ip, e.up, burst))
				}
			}
		}
	}

	script := sb.String()
	if n.Mode == "docker" {
		pidOut, err := n.exec(10*time.Second, "docker", "inspect", "-f", "{{.State.Pid}}", n.Container)
		if err != nil || pidOut == "" || pidOut == "0" {
			return fmt.Errorf("pid контейнера: %v", err)
		}
		out, err := n.exec(20*time.Second, "nsenter", "-t", pidOut, "-n", "--", "sh", "-c", script)
		if err != nil {
			return fmt.Errorf("tc: %v (%s)", err, out)
		}
		return nil
	}
	out, err := n.exec(20*time.Second, "sh", "-c", script)
	if err != nil {
		return fmt.Errorf("tc: %v (%s)", err, out)
	}
	return nil
}

// setLimit задаёт клиенту лимит объёма/срок/скорость. limitType: "", "month", "total".
func (n *Node) setLimit(pub, limitType string, limitBytes, expiresAt int64, rateDown, rateUp int) error {
	if limitType != "" && limitType != "month" && limitType != "total" {
		return fmt.Errorf("тип лимита: month или total")
	}
	if limitBytes < 0 || rateDown < 0 || rateUp < 0 || rateDown > 100000 || rateUp > 100000 {
		return fmt.Errorf("некорректные значения лимитов")
	}
	n.mu.Lock()
	c := n.clients[pub]
	if c == nil {
		// клиент, созданный вне панели: заводим в БД строчку с IP из конфига
		if sc, err := n.readConf(); err == nil {
			if m := peerBlock(sc.raw, pub); m != "" {
				ip := extractIP(m)
				c = &Client{Name: pub[:8], PubKey: pub, IP: ip, Enabled: true}
				n.clients[pub] = c
			}
		}
		if c == nil {
			n.mu.Unlock()
			return fmt.Errorf("клиент не найден")
		}
	}
	wasBlockedByLimit := c.LimitBlocked
	c.LimitType = limitType
	c.LimitBytes = limitBytes
	c.ExpiresAt = expiresAt
	c.RateDown = rateDown
	c.RateUp = rateUp
	c.LimitBlocked = false
	n.saveDBLocked()
	n.mu.Unlock()

	audit("[%s] лимиты клиента %s: тип=%s объём=%d МБ срок=%d скорость %d/%d Мбит/с",
		n.ID, pub, limitType, limitBytes/1048576, expiresAt, rateDown, rateUp)

	if wasBlockedByLimit {
		// клиент был заблокирован лимитом — возвращаем доступ, если новые
		// условия (больше объём или сброшен расход) его уже не блокируют
		n.mu.Lock()
		ok := !(c.ExpiresAt > 0 && c.ExpiresAt <= time.Now().Unix()) &&
			(c.LimitBytes == 0 || c.usageOf() < c.LimitBytes)
		n.mu.Unlock()
		if ok {
			n.setEnabled(pub, true)
		}
	}
	return nil
}

func extractIP(block string) string {
	for _, l := range strings.Split(block, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "AllowedIPs") {
			v := strings.TrimSpace(strings.SplitN(l, "=", 2)[1])
			return strings.Split(v, "/")[0]
		}
	}
	return ""
}

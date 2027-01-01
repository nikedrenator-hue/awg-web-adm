package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Настройки бота хранятся в data/bot.json (не в репозитории). Бот ходит
// в Telegram напрямую по HTTPS (long polling), токен вводится в UI.
type botConfig struct {
	Token   string  `json:"token"`
	Chats   []int64 `json:"chats"` // только эти chat_id имеют доступ
	Enabled bool    `json:"enabled"`
}

var (
	botMu     sync.RWMutex
	botCfg    botConfig
	botOffset int64
)

func botCfgFile() string { return filepath.Join(dataDir, "bot.json") }

func loadBotCfg() {
	botMu.Lock()
	defer botMu.Unlock()
	data, err := os.ReadFile(botCfgFile())
	if err == nil {
		json.Unmarshal(data, &botCfg)
	}
}

func saveBotCfg(c botConfig) error {
	botMu.Lock()
	defer botMu.Unlock()
	botCfg = c
	data, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(botCfgFile(), data, 0o600)
}

func currentBotCfg() botConfig {
	botMu.RLock()
	defer botMu.RUnlock()
	return botCfg
}

// ---------- Telegram HTTP API ----------

func tgPost(method string, vals url.Values, out any) error {
	token := currentBotCfg().Token
	client := &http.Client{Timeout: 40 * time.Second}
	resp, err := client.PostForm("https://api.telegram.org/bot"+token+"/"+method, vals)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var wrap struct {
		OK          bool            `json:"ok"`
		Description string          `json:"description"`
		Result      json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(body, &wrap); err != nil {
		return fmt.Errorf("TG: %s", string(body[:min(200, len(body))]))
	}
	if !wrap.OK {
		return fmt.Errorf("TG: %s", wrap.Description)
	}
	if out != nil && len(wrap.Result) > 0 {
		return json.Unmarshal(wrap.Result, out)
	}
	return nil
}

func tgMessage(chatID int64, text string) error {
	v := url.Values{"chat_id": {strconv.FormatInt(chatID, 10)}, "text": {text}}
	return tgPost("sendMessage", v, nil)
}

func tgDocument(chatID int64, filename, content, caption string) error {
	token := currentBotCfg().Token
	buf := &bytes.Buffer{}
	w := multipart.NewWriter(buf)
	w.WriteField("chat_id", strconv.FormatInt(chatID, 10))
	if caption != "" {
		w.WriteField("caption", caption)
	}
	hdr := textproto.MIMEHeader{}
	hdr.Set("Content-Disposition", fmt.Sprintf(`form-data; name="document"; filename="%s"`, filename))
	hdr.Set("Content-Type", "application/octet-stream")
	p, err := w.CreatePart(hdr)
	if err != nil {
		return err
	}
	p.Write([]byte(content))
	w.Close()
	req, _ := http.NewRequest("POST", "https://api.telegram.org/bot"+token+"/sendDocument", buf)
	req.Header.Set("Content-Type", w.FormDataContentType())
	client := &http.Client{Timeout: 40 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}

// ---------- цикл бота ----------

func botLoop() {
	// ждём включения в настройках
	for {
		cfg := currentBotCfg()
		if !cfg.Enabled || cfg.Token == "" {
			time.Sleep(5 * time.Second)
			continue
		}
		v := url.Values{
			"timeout": {"25"},
			"offset":  {strconv.FormatInt(botOffset, 10)},
		}
		var updates []struct {
			UpdateID int64 `json:"update_id"`
			Message  *struct {
				Text string `json:"text"`
				Chat struct {
					ID int64 `json:"id"`
				} `json:"chat"`
			} `json:"message"`
		}
		err := tgPost("getUpdates", v, &updates)
		if err != nil {
			log.Printf("bot: %v", err)
			time.Sleep(5 * time.Second)
			continue
		}
		for _, u := range updates {
			botOffset = u.UpdateID + 1
			if u.Message == nil || u.Message.Text == "" {
				continue
			}
			go handleBotCommand(u.Message.Chat.ID, u.Message.Text)
		}
	}
}

func chatAllowed(chatID int64) bool {
	for _, c := range currentBotCfg().Chats {
		if c == chatID {
			return true
		}
	}
	return false
}

func handleBotCommand(chatID int64, text string) {
	fields := strings.Fields(strings.TrimSpace(text))
	if len(fields) == 0 {
		return
	}
	cmd := strings.ToLower(strings.SplitN(fields[0], "@", 2)[0])
	args := fields[1:]

	if !chatAllowed(chatID) {
		tgMessage(chatID, fmt.Sprintf("У вас нет доступа к этому боту. Ваш chat ID: %d — добавьте его в настройках бота панели.", chatID))
		return
	}

	switch cmd {
	case "/start", "/help":
		tgMessage(chatID, `Бот панели AmneziaWG. Команды:
/status [нода] — состояние ноды (по умолчанию local)
/nodes — список нод
/clients [нода] — клиенты ноды
/add <нода> <имя> — создать клиента (конфиг и vpn-ссылка)
/block <нода> <имя> и /unblock <нода> <имя> — блок/разблок
/del <нода> <имя> — удалить клиента
/limit <нода> <имя> <ГБ> — месячный лимит (0 — снять)
/renew <нода> <имя> <дней> — продлить срок действия`)
	case "/nodes":
		var sb strings.Builder
		for _, n := range listNodes() {
			fmt.Fprintf(&sb, "• %s (%s) — %s", n.ID, n.Title, n2sLabel(n))
			sb.WriteString("\n")
		}
		tgMessage(chatID, sb.String())
	case "/status":
		n := botNode(args, 0)
		if n == nil {
			tgMessage(chatID, "нода не найдена")
			return
		}
		s := n.status()
		if !s.OK {
			tgMessage(chatID, "нода недоступна: "+fmt.Sprint(s.Server["error"]))
			return
		}
		tgMessage(chatID, fmt.Sprintf("%s (%s)\nendpoint: %s\nпиров: %v, онлайн: %v\nтрафик: ↓ %s / ↑ %s",
			n.Title, n.ID, s.Server["endpoint"], s.Server["peers"], s.Server["online"],
			fmtBytesBot(s.Server["rx"]), fmtBytesBot(s.Server["tx"])))
	case "/clients":
		n := botNode(args, 0)
		if n == nil {
			tgMessage(chatID, "нода не найдена")
			return
		}
		s := n.status()
		var sb strings.Builder
		sb.WriteString("Клиенты " + n.ID + ":\n")
		for _, c := range s.Clients {
			st := "офлайн"
			if c.Online {
				st = "онлайн"
			}
			if !c.Enabled {
				st = "блок"
			}
			fmt.Fprintf(&sb, "• %s (%s) — %s", c.Name, c.IP, st)
			if c.LimitBytes > 0 {
				fmt.Fprintf(&sb, ", %s/%s", fmtBytesBot(c.MonthBytes), fmtBytesBot(c.LimitBytes))
			}
			sb.WriteString("\n")
		}
		msg := sb.String()
		if len(msg) > 3900 {
			msg = msg[:3900] + "\n…(обрезано)"
		}
		tgMessage(chatID, msg)
	case "/add":
		if len(args) < 2 {
			tgMessage(chatID, "формат: /add <нода> <имя>")
			return
		}
		n, err := getNode(args[0])
		if err != nil {
			tgMessage(chatID, err.Error())
			return
		}
		name := strings.Join(args[1:], " ")
		c, cfg, vpn, err := n.createClient(name, true)
		if err != nil {
			tgMessage(chatID, "ошибка: "+err.Error())
			return
		}
		tgDocument(chatID, c.Name+".conf", cfg, "Клиент "+c.Name+" на ноде "+n.ID)
		tgMessage(chatID, vpn)
	case "/block", "/unblock":
		if len(args) < 2 {
			tgMessage(chatID, "формат: "+cmd+" <нода> <имя>")
			return
		}
		n, err := getNode(args[0])
		if err != nil {
			tgMessage(chatID, err.Error())
			return
		}
		pub, name := n.findClient(strings.Join(args[1:], " "))
		if pub == "" {
			tgMessage(chatID, "клиент не найден")
			return
		}
		en := cmd == "/unblock"
		if err := n.setEnabled(pub, en); err != nil {
			tgMessage(chatID, "ошибка: "+err.Error())
			return
		}
		tgMessage(chatID, "OK: "+name+" → "+map[bool]string{true: "разблокирован", false: "заблокирован"}[en])
	case "/del":
		if len(args) < 2 {
			tgMessage(chatID, "формат: /del <нода> <имя>")
			return
		}
		n, err := getNode(args[0])
		if err != nil {
			tgMessage(chatID, err.Error())
			return
		}
		pub, name := n.findClient(strings.Join(args[1:], " "))
		if pub == "" {
			tgMessage(chatID, "клиент не найден")
			return
		}
		if err := n.deleteClient(pub); err != nil {
			tgMessage(chatID, "ошибка: "+err.Error())
			return
		}
		tgMessage(chatID, "OK: удалён "+name)
	case "/limit":
		if len(args) < 3 {
			tgMessage(chatID, "формат: /limit <нода> <имя> <ГБ> (0 — снять лимит)")
			return
		}
		n, err := getNode(args[0])
		if err != nil {
			tgMessage(chatID, err.Error())
			return
		}
		pub, name := n.findClient(args[1])
		if pub == "" {
			tgMessage(chatID, "клиент не найден")
			return
		}
		gb, _ := strconv.ParseFloat(args[2], 64)
		lt := "month"
		if gb <= 0 {
			lt = ""
			gb = 0
		}
		if err := n.setLimit(pub, lt, int64(gb*1073741824), 0, 0, 0); err != nil {
			tgMessage(chatID, "ошибка: "+err.Error())
			return
		}
		tgMessage(chatID, "OK: лимит клиента "+name+" обновлён")
	case "/renew":
		if len(args) < 3 {
			tgMessage(chatID, "формат: /renew <нода> <имя> <дней>")
			return
		}
		n, err := getNode(args[0])
		if err != nil {
			tgMessage(chatID, err.Error())
			return
		}
		pub, name := n.findClient(args[1])
		if pub == "" {
			tgMessage(chatID, "клиент не найден")
			return
		}
		days, _ := strconv.Atoi(args[2])
		if days < 1 || days > 3650 {
			tgMessage(chatID, "дней: 1-3650")
			return
		}
		n.mu.Lock()
		c := n.clients[pub]
		base := time.Now().Unix()
		if c != nil && c.ExpiresAt > base {
			base = c.ExpiresAt
		}
		newExp := base + int64(days)*86400
		lt, lb, rd, ru := "", int64(0), 0, 0
		if c != nil {
			lt, lb, rd, ru = c.LimitType, c.LimitBytes, c.RateDown, c.RateUp
		}
		n.mu.Unlock()
		// передаём старые лимиты объёма и скорости, меняем только срок
		if err := n.setLimit(pub, lt, lb, newExp, rd, ru); err != nil {
			tgMessage(chatID, "ошибка: "+err.Error())
			return
		}
		n.setEnabled(pub, true)
		tgMessage(chatID, fmt.Sprintf("OK: %s продлён на %d дн, до %s", name, days, time.Unix(newExp, 0).Format("02.01.2006")))
	default:
		tgMessage(chatID, "неизвестная команда, /help")
	}
}

func n2sLabel(n *Node) string {
	if n.SSH != "" {
		return n.SSH
	}
	return "local"
}

func fmtBytesBot(v any) string {
	n, _ := v.(int64)
	if n <= 0 {
		return "0"
	}
	units := []string{"B", "KiB", "MiB", "GiB", "TiB"}
	i := 0
	f := float64(n)
	for f >= 1024 && i < len(units)-1 {
		f /= 1024
		i++
	}
	return fmt.Sprintf("%.1f %s", f, units[i])
}

// findClient ищет по pubkey (или его префиксу) либо по точному имени.
func (n *Node) findClient(s string) (string, string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if c := n.clients[s]; c != nil {
		return c.PubKey, c.Name
	}
	for pk, c := range n.clients {
		if strings.HasPrefix(pk, s) && len(s) >= 12 {
			return pk, c.Name
		}
	}
	for pk, c := range n.clients {
		if strings.EqualFold(c.Name, s) {
			return pk, c.Name
		}
	}
	return "", ""
}

func botNode(args []string, idx int) *Node {
	id := "local"
	if len(args) > idx && nodeIDRe.MatchString(args[idx]) {
		id = args[idx]
	}
	n, err := getNode(id)
	if err != nil {
		return nil
	}
	return n
}

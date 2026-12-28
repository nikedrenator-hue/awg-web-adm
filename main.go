// awg-admin — веб-админка сервера AmneziaWG.
//
// Два режима работы:
//   docker — awg крутится в контейнере (как выкладывает приложение Amnezia);
//   host   — amneziawg-tools установлены на самом сервере (awg-quick).
// Контейнер определяется автоматически (docker ps), либо задаётся в
// AWGADM_CONTAINER. Конфиг туннеля (источник истины): AWGADM_CONF.
// Изменения применяются через `awg syncconf` без разрыва сессий.
// Данные панели (имена, приватные ключи выданных клиентов): AWGADM_DIR/data.
// Слушает AWGADM_ADDR (HTTPS, самоподписанный сертификат генерируется при
// первом запуске).
//
// Переменные окружения:
//   AWGADM_CONTAINER   имя docker-контейнера с awg (пусто = авто; если не
//                      найден — режим host)
//   AWGADM_CONF        путь к awg0.conf: в контейнере или на хосте
//   AWGADM_DIR         каталог панели, по умолчанию /opt/awg-admin
//   AWGADM_ADDR        адрес прослушивания, по умолчанию :8443
//   AWGADM_PUBLIC_IP   публичный IP для endpoint в конфигах клиентов
//                      (пусто = определить через ifconfig.me)
package main

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	mode       string // "docker" или "host"
	container  string // имя контейнера (режим docker)
	confPath   string // путь к awg0.conf: в контейнере или на хосте
	clientsTbl string // файл имён клиентов Amnezia (может отсутствовать)

	dir        string
	dataDir    string
	dbFile     string
	passFile   string
	auditFile  string
	backupDir  string
	certFile   string
	keyFile    string
	listenAddr string
	fallbackIP string
)

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// initConfig заполняет параметры из окружения и определяет режим работы.
func initConfig() {
	dir = envOr("AWGADM_DIR", "/opt/awg-admin")
	dataDir = dir + "/data"
	dbFile = dataDir + "/clients.json"
	passFile = dataDir + "/admin.pass"
	auditFile = dataDir + "/audit.log"
	backupDir = dataDir + "/backups"
	certFile = dir + "/cert.pem"
	keyFile = dir + "/key.pem"
	listenAddr = envOr("AWGADM_ADDR", ":8443")
	fallbackIP = envOr("AWGADM_PUBLIC_IP", "")

	container = os.Getenv("AWGADM_CONTAINER")
	if container == "" {
		if c, err := detectAwgContainer(); err == nil {
			container = c
		}
	}
	mode = "host"
	if container != "" {
		mode = "docker"
	}
	confPath = os.Getenv("AWGADM_CONF")
	if confPath == "" {
		if mode == "docker" {
			confPath = "/opt/amnezia/awg/awg0.conf"
		} else {
			confPath = "/etc/amneziawg/awg0.conf"
		}
	}
	clientsTbl = envOr("AWGADM_CLIENTS_TABLE", filepath.Dir(confPath)+"/clientsTable")
	log.Printf("режим: %s, конфиг: %s", mode, confPath)
	if mode == "docker" {
		log.Printf("контейнер: %s", container)
	}
}

// detectAwgContainer ищет среди запущенных контейнеров тот, где крутится awg.
// Кандидат проверяется наличием бинарника awg внутри; при нескольких
// кандидатах предпочитаются те, что упоминают awg/wireguard (а не просто amnezia).
func detectAwgContainer() (string, error) {
	out, err := run(8*time.Second, "docker", "ps", "--format", "{{.Names}}\t{{.Image}}\t{{.Command}}")
	if err != nil || out == "" {
		return "", fmt.Errorf("docker недоступен")
	}
	var generic, exact []string
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(l, "\t")
		if len(f) < 3 {
			continue
		}
		s := strings.ToLower(f[1] + " " + f[2])
		if !strings.Contains(s, "amnezia") && !strings.Contains(s, "awg") && !strings.Contains(s, "wireguard") {
			continue
		}
		// проверяем, что внутри реально есть awg
		if _, err := run(6*time.Second, "docker", "exec", f[0], "sh", "-c", "command -v awg"); err != nil {
			continue
		}
		if strings.Contains(s, "awg") || strings.Contains(s, "wireguard") {
			exact = append(exact, f[0])
		} else {
			generic = append(generic, f[0])
		}
	}
	cand := exact
	if len(cand) == 0 {
		cand = generic
	}
	if len(cand) == 0 {
		return "", fmt.Errorf("контейнер с awg не найден")
	}
	if len(cand) > 1 {
		log.Printf("ВНИМАНИЕ: несколько контейнеров с awg: %s — беру %s (уточните AWGADM_CONTAINER)", strings.Join(cand, ", "), cand[0])
	}
	return cand[0], nil
}

//go:embed index.html
var indexHTML []byte

// ---------- exec helpers ----------

func run(timeout time.Duration, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	type res struct {
		out []byte
		err error
	}
	ch := make(chan res, 1)
	go func() {
		out, err := cmd.CombinedOutput()
		ch <- res{out, err}
	}()
	select {
	case r := <-ch:
		return strings.TrimSpace(string(r.out)), r.err
	case <-time.After(timeout):
		if cmd.Process != nil {
			cmd.Process.Kill()
		}
		return "", fmt.Errorf("timeout")
	}
}

func runStdin(timeout time.Duration, stdin string, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	type res struct {
		out []byte
		err error
	}
	ch := make(chan res, 1)
	go func() {
		out, err := cmd.CombinedOutput()
		ch <- res{out, err}
	}()
	select {
	case r := <-ch:
		return strings.TrimSpace(string(r.out)), r.err
	case <-time.After(timeout):
		if cmd.Process != nil {
			cmd.Process.Kill()
		}
		return "", fmt.Errorf("timeout")
	}
}

// cexec выполняет shell-команду там, где живёт awg: в контейнере или на хосте.
func cexec(timeout time.Duration, shellCmd string) (string, error) {
	if mode == "docker" {
		return run(timeout, "docker", "exec", container, "sh", "-c", shellCmd)
	}
	return run(timeout, "sh", "-c", shellCmd)
}

// cexecStdin — то же, но с данными на stdin (для awg pubkey).
func cexecStdin(timeout time.Duration, stdin, shellCmd string) (string, error) {
	if mode == "docker" {
		return runStdin(timeout, stdin, "docker", "exec", "-i", container, "sh", "-c", shellCmd)
	}
	return runStdin(timeout, stdin, "sh", "-c", shellCmd)
}

// cwrite записывает содержимое в файл там, где живёт конфиг.
func cwrite(path string, data []byte) error {
	if mode == "docker" {
		cmd := exec.Command("docker", "exec", "-i", container, "sh", "-c", "cat > "+path)
		cmd.Stdin = strings.NewReader(string(data))
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
		}
		cexec(5*time.Second, "chmod 600 "+path)
		return nil
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return err
	}
	os.Chmod(path, 0o600)
	return nil
}

// ---------- данные панели ----------

type Client struct {
	Name    string `json:"name"`
	PubKey  string `json:"pubkey"`
	PrivKey string `json:"privkey"`
	PSK     string `json:"psk"`
	IP      string `json:"ip"`
	Created string `json:"created"`
	Enabled bool   `json:"enabled"`
	Block   string `json:"block,omitempty"` // текст [Peer]-блока у заблокированного клиента
}

var (
	dbMu sync.Mutex
	db   = map[string]*Client{} // pubkey -> client
)

func loadDB() {
	data, err := os.ReadFile(dbFile)
	if err != nil {
		return
	}
	var list []Client
	if json.Unmarshal(data, &list) == nil {
		for i := range list {
			c := list[i]
			db[c.PubKey] = &c
		}
	}
}

func saveDB() {
	dbMu.Lock()
	defer dbMu.Unlock()
	list := []*Client{}
	for _, c := range db {
		list = append(list, c)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].IP < list[j].IP })
	data, _ := json.MarshalIndent(list, "", "  ")
	tmp := dbFile + ".tmp"
	os.WriteFile(tmp, data, 0o600)
	os.Rename(tmp, dbFile)
}

func audit(format string, args ...any) {
	msg := time.Now().Format("2006-01-02 15:04:05") + " " + fmt.Sprintf(format, args...) + "\n"
	f, err := os.OpenFile(auditFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		f.WriteString(msg)
		f.Close()
	}
	log.Printf("[audit] "+format, args...)
}

// ---------- пароль и сессии ----------

func hashPassword(salt []byte, pw string) string {
	h := sha256.Sum256(append(salt, []byte(pw)...))
	return hex.EncodeToString(h[:])
}

func checkPassword(pw string) bool {
	data, err := os.ReadFile(passFile)
	if err != nil {
		return false
	}
	parts := strings.Split(strings.TrimSpace(string(data)), ":")
	if len(parts) != 2 {
		return false
	}
	salt, err := hex.DecodeString(parts[0])
	if err != nil {
		return false
	}
	return hashPassword(salt, pw) == parts[1]
}

func setPassword(pw string) error {
	salt := make([]byte, 16)
	rand.Read(salt)
	return os.WriteFile(passFile, []byte(hex.EncodeToString(salt)+":"+hashPassword(salt, pw)), 0o600)
}

var (
	sessMu   sync.Mutex
	sessions = map[string]time.Time{}
)

func newSession() string {
	b := make([]byte, 16)
	rand.Read(b)
	tok := hex.EncodeToString(b)
	sessMu.Lock()
	defer sessMu.Unlock()
	now := time.Now()
	for t, exp := range sessions {
		if !now.Before(exp) {
			delete(sessions, t)
		}
	}
	sessions[tok] = now.Add(24 * time.Hour)
	return tok
}

func authed(r *http.Request) bool {
	c, err := r.Cookie("awgadm_sess")
	if err != nil {
		return false
	}
	sessMu.Lock()
	defer sessMu.Unlock()
	exp, ok := sessions[c.Value]
	if !ok || !time.Now().Before(exp) {
		delete(sessions, c.Value)
		return false
	}
	return true
}

func dropSession(r *http.Request) {
	c, err := r.Cookie("awgadm_sess")
	if err != nil {
		return
	}
	sessMu.Lock()
	delete(sessions, c.Value)
	sessMu.Unlock()
}

// ---------- модель конфигурации сервера ----------

type serverConf struct {
	raw      string
	privKey  string
	address  string // например "10.8.1.0/24"
	port     int
	obf      [][2]string // Jc, Jmin, Jmax, S1..S4, H1..H4 (порядок сохраняется)
	peerKeys []string    // публичные ключи включённых пиров (порядок файла)
}

func readConf() (*serverConf, error) {
	raw, err := cexec(10*time.Second, "cat "+confPath)
	if err != nil {
		return nil, fmt.Errorf("читаю конфиг: %v", err)
	}
	sc := &serverConf{raw: raw}
	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "[") {
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "PrivateKey":
			sc.privKey = v
		case "Address":
			sc.address = v
		case "ListenPort":
			sc.port, _ = strconv.Atoi(v)
		default:
			if strings.HasPrefix(k, "J") || strings.HasPrefix(k, "S") || strings.HasPrefix(k, "H") {
				sc.obf = append(sc.obf, [2]string{k, v})
			}
		}
	}
	_, blocks := splitPeers(raw)
	for _, b := range blocks {
		if pk := peerPubKey(b); pk != "" {
			sc.peerKeys = append(sc.peerKeys, pk)
		}
	}
	return sc, nil
}

// splitPeers разбивает raw на часть до первого [Peer] и список блоков пиров.
// Блок включает заголовок [Peer] и заканчивается пустой строкой.
func splitPeers(raw string) (string, []string) {
	lines := strings.Split(raw, "\n")
	start := -1
	for i, l := range lines {
		if strings.TrimSpace(l) == "[Peer]" {
			start = i
			break
		}
	}
	if start == -1 {
		return raw, nil
	}
	head := strings.Join(lines[:start], "\n")
	var blocks []string
	var cur []string
	for _, l := range lines[start:] {
		if strings.TrimSpace(l) == "[Peer]" && len(cur) > 0 {
			blocks = append(blocks, strings.Join(cur, "\n")+"\n\n")
			cur = nil
		}
		cur = append(cur, l)
	}
	if len(cur) > 0 {
		blocks = append(blocks, strings.Join(cur, "\n")+"\n\n")
	}
	return head, blocks
}

func peerPubKey(block string) string {
	for _, l := range strings.Split(block, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if ok && strings.TrimSpace(k) == "PublicKey" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// peerBlock возвращает текст [Peer]-блока с данным ключом.
func peerBlock(raw, pubkey string) string {
	_, blocks := splitPeers(raw)
	for _, b := range blocks {
		if peerPubKey(b) == pubkey {
			return b
		}
	}
	return ""
}

// removePeer возвращает raw без блока пира.
func removePeer(raw, pubkey string) string {
	head, blocks := splitPeers(raw)
	var kept []string
	for _, b := range blocks {
		if peerPubKey(b) != pubkey {
			kept = append(kept, b)
		}
	}
	return head + "\n" + strings.Join(kept, "")
}

// backupConf сохраняет текущий конфиг в backups панели.
func backupConf() {
	ts := time.Now().Format("20060102-150405")
	dst := filepath.Join(backupDir, "awg0-"+ts+".conf")
	if mode == "docker" {
		run(10*time.Second, "docker", "cp", container+":"+confPath, dst)
		return
	}
	run(10*time.Second, "cp", confPath, dst)
}

// applyConf применяет конфиг из файла в рантайм без разрыва сессий.
func applyConf() error {
	_, err := cexec(15*time.Second, "awg-quick strip "+confPath+" | awg syncconf awg0 /dev/stdin")
	return err
}

// ---------- рантайм-состояние ----------

type peerState struct {
	Handshake time.Time
	Rx        int64
	Tx        int64
	Endpoint  string
}

func runtimePeers() map[string]peerState {
	out, err := cexec(10*time.Second, "awg show awg0 dump")
	if err != nil {
		return nil
	}
	st := map[string]peerState{}
	lines := strings.Split(out, "\n")
	for _, l := range lines[1:] { // первая строка — интерфейс
		f := strings.Split(l, "\t")
		if len(f) < 7 {
			continue
		}
		var ps peerState
		ps.Endpoint = f[2]
		if hs, err := strconv.ParseInt(f[4], 10, 64); err == nil && hs > 0 {
			ps.Handshake = time.Unix(hs, 0)
		}
		ps.Rx, _ = strconv.ParseInt(f[5], 10, 64)
		ps.Tx, _ = strconv.ParseInt(f[6], 10, 64)
		st[f[0]] = ps
	}
	return st
}

// serverPubKey получает публичный ключ сервера: из файла Amnezia рядом
// с конфигом либо выводит из приватного ключа.
func serverPubKey() string {
	out, err := cexec(5*time.Second, "cat "+filepath.Dir(confPath)+"/wireguard_server_public_key.key 2>/dev/null")
	if err == nil && strings.TrimSpace(out) != "" && !strings.Contains(out, " ") {
		return strings.TrimSpace(out)
	}
	sc, err := readConf()
	if err != nil || sc.privKey == "" {
		return ""
	}
	pub, err := cexecStdin(10*time.Second, sc.privKey+"\n", "awg pubkey")
	if err != nil {
		return ""
	}
	return pub
}

// amneziaNames: pubkey -> имя из clientsTable (клиенты, созданные через приложение Amnezia).
func amneziaNames() map[string]string {
	out, err := cexec(5*time.Second, "cat "+clientsTbl)
	if err != nil {
		return nil
	}
	var tbl []struct {
		ClientID string `json:"clientId"`
		UserData struct {
			ClientName string `json:"clientName"`
		} `json:"userData"`
	}
	if json.Unmarshal([]byte(out), &tbl) != nil {
		return nil
	}
	names := map[string]string{}
	for _, c := range tbl {
		if c.UserData.ClientName != "" {
			names[c.ClientID] = c.UserData.ClientName
		}
	}
	return names
}

var publicIP = ""

func detectPublicIP() {
	if fallbackIP != "" {
		publicIP = fallbackIP
		return
	}
	// предпочитаем IPv4: endpoint для клиентов должен быть тем же адресом, что и у SSH
	out, err := run(6*time.Second, "curl", "-4", "-s", "--max-time", "5", "ifconfig.me")
	if err == nil && net.ParseIP(out) != nil && !strings.Contains(out, ":") {
		publicIP = out
		return
	}
	out, err = run(6*time.Second, "curl", "-s", "--max-time", "5", "ifconfig.me")
	if err == nil && net.ParseIP(out) != nil && !strings.Contains(out, ":") {
		publicIP = out
		return
	}
	publicIP = "127.0.0.1"
	log.Printf("ВНИМАНИЕ: публичный IP не определён, задайте AWGADM_PUBLIC_IP и перезапустите")
}

// ---------- статус ----------

type clientStatus struct {
	PubKey    string `json:"pubkey"`
	Name      string `json:"name"`
	IP        string `json:"ip"`
	Enabled   bool   `json:"enabled"`
	Online    bool   `json:"online"`
	Handshake int64  `json:"handshake"` // unix, 0 = не было
	Rx        int64  `json:"rx"`
	Tx        int64  `json:"tx"`
	Config    bool   `json:"config"` // панель хранит приватный ключ (можно выдать конфиг)
	Created   string `json:"created"`
}

type statusResp struct {
	OK      bool           `json:"ok"`
	Server  map[string]any `json:"server"`
	Clients []clientStatus `json:"clients"`
	Log     []string       `json:"log"`
}

func getStatus() statusResp {
	resp := statusResp{OK: true, Server: map[string]any{}}
	sc, err := readConf()
	if err != nil {
		resp.OK = false
		resp.Server["error"] = err.Error()
		return resp
	}
	rt := runtimePeers()
	names := amneziaNames()

	resp.Server["pubkey"] = serverPubKey()
	resp.Server["endpoint"] = fmt.Sprintf("%s:%d", publicIP, sc.port)
	resp.Server["subnet"] = sc.address
	resp.Server["port"] = sc.port
	resp.Server["peers"] = len(sc.peerKeys)
	online := 0
	for k, ps := range rt {
		if !ps.Handshake.IsZero() && time.Since(ps.Handshake) < 3*time.Minute {
			_ = k
			online++
		}
	}
	resp.Server["online"] = online
	var totalRx, totalTx int64
	for _, ps := range rt {
		totalRx += ps.Rx
		totalTx += ps.Tx
	}
	resp.Server["rx"] = totalRx
	resp.Server["tx"] = totalTx

	for _, pk := range sc.peerKeys {
		cs := clientStatus{PubKey: pk, Enabled: true, Handshake: -1}
		if m := regexp.MustCompile(`AllowedIPs\s*=\s*([\d.]+)`).FindStringSubmatch(peerBlock(sc.raw, pk)); m != nil {
			cs.IP = m[1]
		}
		dbMu.Lock()
		if c := db[pk]; c != nil {
			cs.Name = c.Name
			cs.IP = c.IP
			cs.Config = c.PrivKey != ""
			cs.Created = c.Created
		}
		dbMu.Unlock()
		if cs.Name == "" {
			cs.Name = names[pk]
		}
		if ps, ok := rt[pk]; ok {
			cs.Rx, cs.Tx = ps.Rx, ps.Tx
			if !ps.Handshake.IsZero() {
				cs.Handshake = ps.Handshake.Unix()
				cs.Online = time.Since(ps.Handshake) < 3*time.Minute
			}
		}
		resp.Clients = append(resp.Clients, cs)
	}
	// заблокированные клиенты из БД панели
	var disabled []*Client
	dbMu.Lock()
	for _, c := range db {
		if !c.Enabled {
			disabled = append(disabled, c)
		}
	}
	dbMu.Unlock()
	sort.Slice(disabled, func(i, j int) bool { return disabled[i].IP < disabled[j].IP })
	for _, c := range disabled {
		resp.Clients = append(resp.Clients, clientStatus{
			PubKey: c.PubKey, Name: c.Name, IP: c.IP, Enabled: false, Handshake: -1, Config: c.PrivKey != "", Created: c.Created,
		})
	}

	if data, err := os.ReadFile(auditFile); err == nil {
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		if len(lines) > 15 {
			lines = lines[len(lines)-15:]
		}
		for i := len(lines) - 1; i >= 0; i-- {
			resp.Log = append(resp.Log, lines[i])
		}
	}
	return resp
}

// ---------- действия ----------

var nameRe = regexp.MustCompile(`^[\p{L}0-9 _.\-]{1,40}$`)

// actionMu сериализует изменения конфига (добавление/блокировка/удаление).
var actionMu sync.Mutex

func genKeypair() (priv, pub string, err error) {
	priv, err = cexec(10*time.Second, "awg genkey")
	if err != nil {
		return "", "", err
	}
	pub, err = cexecStdin(10*time.Second, priv+"\n", "awg pubkey")
	if err != nil {
		return "", "", err
	}
	return priv, pub, nil
}

func genPSK() (string, error) {
	return cexec(10*time.Second, "awg genpsk")
}

// allocIP находит свободный IP в подсети сервера.
func allocIP(sc *serverConf) (string, error) {
	_, ipnet, err := net.ParseCIDR(sc.address)
	if err != nil {
		return "", fmt.Errorf("некорректная подсеть сервера: %s", sc.address)
	}
	used := map[string]bool{}
	for _, pk := range sc.peerKeys {
		if b := peerBlock(sc.raw, pk); b != "" {
			re := regexp.MustCompile(`AllowedIPs\s*=\s*(\S+)`)
			if m := re.FindStringSubmatch(b); m != nil {
				used[strings.Split(m[1], "/")[0]] = true
			}
		}
	}
	dbMu.Lock()
	for _, c := range db {
		used[c.IP] = true
	}
	dbMu.Unlock()
	ip := ipnet.IP.Mask(ipnet.Mask)
	for i := 0; i < 254; i++ {
		ip = nextIP(ip)
		if !used[ip.String()] && ipnet.Contains(ip) {
			return ip.String(), nil
		}
	}
	return "", fmt.Errorf("свободных IP нет в подсети %s", sc.address)
}

func nextIP(ip net.IP) net.IP {
	ip = append(net.IP(nil), ip.To4()...)
	for i := 3; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			break
		}
	}
	return ip
}

// clientConfig собирает готовый конфиг клиента формата awg-quick.
func clientConfig(sc *serverConf, c *Client) string {
	var sb strings.Builder
	sb.WriteString("[Interface]\n")
	sb.WriteString("PrivateKey = " + c.PrivKey + "\n")
	sb.WriteString(fmt.Sprintf("Address = %s/32\n", c.IP))
	sb.WriteString("DNS = 1.1.1.1\n")
	for _, kv := range sc.obf {
		sb.WriteString(kv[0] + " = " + kv[1] + "\n")
	}
	sb.WriteString("\n[Peer]\n")
	sb.WriteString("PublicKey = " + serverPubKey() + "\n")
	sb.WriteString("PresharedKey = " + c.PSK + "\n")
	sb.WriteString("AllowedIPs = 0.0.0.0/0\n")
	sb.WriteString(fmt.Sprintf("Endpoint = %s:%d\n", publicIP, sc.port))
	sb.WriteString("PersistentKeepalive = 25\n")
	return sb.String()
}

// addClient создаёт клиента: ключи, IP, запись в конфиг, применение.
// createClient создаёт клиента: ключи, IP, запись в конфиг (если включён),
// применение в рантайме. Выключенный клиент хранит блок у себя в БД и в
// конфиг не попадает — доступ сразу не работает, включение раздаёт потом.
func createClient(name string, enabled bool) (*Client, string, error) {
	actionMu.Lock()
	defer actionMu.Unlock()
	if !nameRe.MatchString(name) {
		return nil, "", fmt.Errorf("имя: 1-40 символов (буквы, цифры, пробел, _ . -)")
	}
	sc, err := readConf()
	if err != nil {
		return nil, "", err
	}
	priv, pub, err := genKeypair()
	if err != nil {
		return nil, "", fmt.Errorf("генерация ключей: %v", err)
	}
	psk, err := genPSK()
	if err != nil {
		return nil, "", fmt.Errorf("генерация PSK: %v", err)
	}
	ip, err := allocIP(sc)
	if err != nil {
		return nil, "", err
	}
	dbMu.Lock()
	for _, c := range db {
		if c.Name == name {
			dbMu.Unlock()
			return nil, "", fmt.Errorf("клиент с именем %q уже есть", name)
		}
	}
	dbMu.Unlock()

	block := fmt.Sprintf("[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s/32\n\n", pub, psk, ip)
	if enabled {
		backupConf()
		if err := cwrite(confPath, []byte(strings.TrimRight(sc.raw, "\n")+"\n\n"+block)); err != nil {
			return nil, "", fmt.Errorf("запись конфига: %v", err)
		}
		if err := applyConf(); err != nil {
			return nil, "", fmt.Errorf("применение конфига: %v", err)
		}
	}
	c := &Client{
		Name: name, PubKey: pub, PrivKey: priv, PSK: psk, IP: ip,
		Created: time.Now().Format("2006-01-02 15:04"), Enabled: enabled,
	}
	if !enabled {
		c.Block = block
	}
	dbMu.Lock()
	db[pub] = c
	dbMu.Unlock()
	saveDB()
	if enabled {
		audit("добавлен клиент %q (%s, %s)", name, pub, ip)
	} else {
		audit("создан (выключен) клиент %q (%s, %s)", name, pub, ip)
	}
	return c, clientConfig(sc, c), nil
}

// addClient — обычное добавление сразу включённым клиентом.
func addClient(name string) (*Client, string, error) {
	return createClient(name, true)
}

// addBatch массово создаёт клиентов по шаблону prefix+номер и возвращает
// zip-архив с конфигами и сводкой. При ошибке посередине созданные ранее
// клиенты остаются, в архив добавляется ERRORS.txt.
func addBatch(prefix string, count int, enabled bool) ([]byte, int, error) {
	if !nameRe.MatchString(prefix) || len(prefix) > 36 {
		return nil, 0, fmt.Errorf("префикс: 1-36 символов (буквы, цифры, пробел, _ . -)")
	}
	if count < 1 || count > 50 {
		return nil, 0, fmt.Errorf("количество: 1-50")
	}
	buf := &bytes.Buffer{}
	zw := zip.NewWriter(buf)
	var summary strings.Builder
	created := 0
	for i := 1; i <= count; i++ {
		name := fmt.Sprintf("%s%d", prefix, i)
		c, cfg, err := createClient(name, enabled)
		if err != nil {
			f, _ := zw.Create("ERRORS.txt")
			fmt.Fprintf(f, "остановлено на %q: %v\nсоздано до остановки: %d\n", name, err, created)
			audit("массовое создание %q остановлено: %v (создано %d)", prefix, err, created)
			break
		}
		f, _ := zw.Create(name + ".conf")
		f.Write([]byte(cfg))
		fmt.Fprintf(&summary, "%-24s %s\n", name, c.IP)
		created++
	}
	f, _ := zw.Create("_сводка.txt")
	f.Write([]byte("клиент                ip туннеля\n" + summary.String()))
	zw.Close()
	return buf.Bytes(), created, nil
}

// setEnabled включает/выключает клиента (убирает/возвращает блок в конфиге).
func setEnabled(pub string, enabled bool) error {
	actionMu.Lock()
	defer actionMu.Unlock()
	sc, err := readConf()
	if err != nil {
		return err
	}
	dbMu.Lock()
	c := db[pub]
	dbMu.Unlock()
	if c == nil {
		return fmt.Errorf("клиент не найден в базе панели")
	}
	present := false
	for _, pk := range sc.peerKeys {
		if pk == pub {
			present = true
		}
	}
	if enabled == present {
		return nil // уже в нужном состоянии
	}
	backupConf()
	var newRaw string
	if enabled {
		newRaw = strings.TrimRight(sc.raw, "\n") + "\n\n" + c.Block
		c.Block = ""
	} else {
		c.Block = peerBlock(sc.raw, pub)
		if c.Block == "" {
			return fmt.Errorf("блок пира не найден в конфиге")
		}
		newRaw = removePeer(sc.raw, pub)
	}
	if err := cwrite(confPath, []byte(newRaw)); err != nil {
		return fmt.Errorf("запись конфига: %v", err)
	}
	if err := applyConf(); err != nil {
		return fmt.Errorf("применение конфига: %v", err)
	}
	c.Enabled = enabled
	saveDB()
	if enabled {
		audit("разблокирован клиент %q (%s)", c.Name, pub)
	} else {
		audit("заблокирован клиент %q (%s)", c.Name, pub)
	}
	return nil
}

func deleteClient(pub string) error {
	actionMu.Lock()
	defer actionMu.Unlock()
	sc, err := readConf()
	if err != nil {
		return err
	}
	dbMu.Lock()
	c := db[pub]
	dbMu.Unlock()
	name := pub
	if c != nil {
		name = c.Name
	}
	backupConf()
	newRaw := removePeer(sc.raw, pub)
	if err := cwrite(confPath, []byte(newRaw)); err != nil {
		return fmt.Errorf("запись конфига: %v", err)
	}
	if err := applyConf(); err != nil {
		return fmt.Errorf("применение конфига: %v", err)
	}
	dbMu.Lock()
	delete(db, pub)
	dbMu.Unlock()
	saveDB()
	audit("удалён клиент %q (%s)", name, pub)
	return nil
}

func renameClient(pub, name string) error {
	if !nameRe.MatchString(name) {
		return fmt.Errorf("имя: 1-40 символов (буквы, цифры, пробел, _ . -)")
	}
	dbMu.Lock()
	c := db[pub]
	dbMu.Unlock()
	if c == nil {
		return fmt.Errorf("клиент не найден в базе панели")
	}
	old := c.Name
	c.Name = name
	saveDB()
	audit("переименован клиент %q -> %q", old, name)
	return nil
}

// getClientConfig выдаёт конфиг существующего клиента из БД панели.
func getClientConfig(pub string) (string, error) {
	dbMu.Lock()
	c := db[pub]
	dbMu.Unlock()
	if c == nil || c.PrivKey == "" {
		return "", fmt.Errorf("конфиг недоступен: клиент создан вне панели (ключ только на устройстве)")
	}
	sc, err := readConf()
	if err != nil {
		return "", err
	}
	return clientConfig(sc, c), nil
}

// ---------- HTTP ----------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func msgResult(err error) map[string]string {
	if err == nil {
		return map[string]string{"message": "OK"}
	}
	return map[string]string{"error": err.Error()}
}

// sameOrigin — проверка Origin/Referer для POST (защита от CSRF).
func sameOrigin(r *http.Request) bool {
	ref := r.Header.Get("Origin")
	if ref == "" {
		ref = r.Header.Get("Referer")
	}
	if ref == "" {
		return true // небраузерный клиент
	}
	u, err := url.Parse(ref)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

func main() {
	initConfig()
	loadDB()
	detectPublicIP()
	os.MkdirAll(dataDir, 0o700)
	os.MkdirAll(backupDir, 0o700)

	// первый запуск: генерируем случайный пароль администратора
	if _, err := os.Stat(passFile); os.IsNotExist(err) {
		b := make([]byte, 9)
		rand.Read(b)
		pw := hex.EncodeToString(b)
		if err := setPassword(pw); err == nil {
			log.Printf("============================================================")
			log.Printf("Первый запуск. Пароль администратора: %s", pw)
			log.Printf("Смените его в разделе настроек после входа.")
			log.Printf("============================================================")
		}
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(indexHTML)
	})

	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, msgResult(fmt.Errorf("method")))
			return
		}
		r.ParseForm()
		if checkPassword(r.PostForm.Get("password")) {
			http.SetCookie(w, &http.Cookie{
				Name: "awgadm_sess", Value: newSession(), Path: "/",
				HttpOnly: true, MaxAge: 86400, SameSite: http.SameSiteLaxMode,
			})
			writeJSON(w, 200, map[string]string{"message": "ok"})
			return
		}
		audit("неудачная попытка входа с %s", r.RemoteAddr)
		writeJSON(w, 401, msgResult(fmt.Errorf("неверный пароль")))
	})

	mux.HandleFunc("/api/logout", func(w http.ResponseWriter, r *http.Request) {
		dropSession(r)
		http.SetCookie(w, &http.Cookie{Name: "awgadm_sess", Value: "", Path: "/", MaxAge: -1})
		writeJSON(w, 200, map[string]string{"message": "ok"})
	})

	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			writeJSON(w, 401, msgResult(fmt.Errorf("unauthorized")))
			return
		}
		writeJSON(w, 200, getStatus())
	})

	mux.HandleFunc("/api/add", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) || !sameOrigin(r) {
			writeJSON(w, 403, msgResult(fmt.Errorf("forbidden")))
			return
		}
		r.ParseForm()
		c, cfg, err := addClient(strings.TrimSpace(r.PostForm.Get("name")))
		if err != nil {
			audit("ошибка добавления клиента: %v", err)
			writeJSON(w, 400, msgResult(err))
			return
		}
		writeJSON(w, 200, map[string]string{"message": "добавлен " + c.Name, "config": cfg})
	})

	mux.HandleFunc("/api/addbatch", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) || !sameOrigin(r) {
			writeJSON(w, 403, msgResult(fmt.Errorf("forbidden")))
			return
		}
		r.ParseForm()
		count, _ := strconv.Atoi(r.PostForm.Get("count"))
		enabled := r.PostForm.Get("disabled") != "1"
		data, created, err := addBatch(strings.TrimSpace(r.PostForm.Get("prefix")), count, enabled)
		if err != nil {
			writeJSON(w, 400, msgResult(err))
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", "attachment; filename=awg-clients-"+r.PostForm.Get("prefix")+".zip")
		w.Write(data)
		_ = created
	})

	mux.HandleFunc("/api/toggle", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) || !sameOrigin(r) {
			writeJSON(w, 403, msgResult(fmt.Errorf("forbidden")))
			return
		}
		r.ParseForm()
		enabled := r.PostForm.Get("enabled") == "1"
		if err := setEnabled(strings.TrimSpace(r.PostForm.Get("pubkey")), enabled); err != nil {
			writeJSON(w, 400, msgResult(err))
			return
		}
		writeJSON(w, 200, map[string]string{"message": "OK"})
	})

	mux.HandleFunc("/api/delete", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) || !sameOrigin(r) {
			writeJSON(w, 403, msgResult(fmt.Errorf("forbidden")))
			return
		}
		r.ParseForm()
		if err := deleteClient(strings.TrimSpace(r.PostForm.Get("pubkey"))); err != nil {
			writeJSON(w, 400, msgResult(err))
			return
		}
		writeJSON(w, 200, map[string]string{"message": "OK"})
	})

	mux.HandleFunc("/api/rename", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) || !sameOrigin(r) {
			writeJSON(w, 403, msgResult(fmt.Errorf("forbidden")))
			return
		}
		r.ParseForm()
		if err := renameClient(strings.TrimSpace(r.PostForm.Get("pubkey")), strings.TrimSpace(r.PostForm.Get("name"))); err != nil {
			writeJSON(w, 400, msgResult(err))
			return
		}
		writeJSON(w, 200, map[string]string{"message": "OK"})
	})

	mux.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			writeJSON(w, 401, msgResult(fmt.Errorf("unauthorized")))
			return
		}
		cfg, err := getClientConfig(r.URL.Query().Get("pubkey"))
		if err != nil {
			writeJSON(w, 400, msgResult(err))
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=awg-client.conf")
		io.WriteString(w, cfg)
	})

	mux.HandleFunc("/api/backup", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			writeJSON(w, 401, msgResult(fmt.Errorf("unauthorized")))
			return
		}
		out, err := run(15*time.Second, "tar", "czf", "-", "-C", dir, "data")
		if err != nil {
			writeJSON(w, 500, msgResult(err))
			return
		}
		audit("скачан бэкап данных панели")
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", "attachment; filename=awg-admin-backup.tar.gz")
		io.WriteString(w, out)
	})

	mux.HandleFunc("/api/password", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) || !sameOrigin(r) {
			writeJSON(w, 403, msgResult(fmt.Errorf("forbidden")))
			return
		}
		r.ParseForm()
		old, newPw := r.PostForm.Get("old"), r.PostForm.Get("new")
		if !checkPassword(old) {
			writeJSON(w, 400, msgResult(fmt.Errorf("текущий пароль неверен")))
			return
		}
		if len(newPw) < 8 {
			writeJSON(w, 400, msgResult(fmt.Errorf("новый пароль: минимум 8 символов")))
			return
		}
		if err := setPassword(newPw); err != nil {
			writeJSON(w, 500, msgResult(err))
			return
		}
		audit("сменён пароль администратора")
		writeJSON(w, 200, map[string]string{"message": "пароль изменён"})
	})

	if _, err := os.Stat(certFile); os.IsNotExist(err) {
		log.Printf("генерирую самоподписанный сертификат...")
		_, err := run(60*time.Second, "openssl", "req", "-x509", "-newkey", "rsa:2048",
			"-keyout", keyFile, "-out", certFile, "-days", "3650", "-nodes",
			"-subj", "/CN=awg-admin", "-addext", "subjectAltName=IP:"+publicIP)
		if err != nil {
			log.Fatalf("openssl: %v", err)
		}
	}

	log.Printf("awg-admin слушает https://%s%s", publicIP, listenAddr)
	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Fatal(srv.ListenAndServeTLS(certFile, keyFile))
}

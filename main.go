// awg-admin — веб-админка сервера(ов) AmneziaWG.
//
// Поддерживает несколько нод: локальную (docker-контейнер или awg на хосте)
// и удалённые серверы, к которым панель ходит по SSH без пароля
// (выделенный ключ в data/id_ed25519). Нода = режим (docker/host) +
// контейнер + путь к awg0.conf. У каждой ноды своя база клиентов.
//
// Конфиг туннеля (источник истины) правится через `awg syncconf` — без
// разрыва сессий. Данные панели: AWGADM_DIR/data (nodes/<id>/clients.json,
// nodes.json, backups внутри каталога ноды).
//
// Переменные окружения (для локальной ноды; удалённые ноды задаются в UI):
//
//	AWGADM_CONTAINER   имя docker-контейнера с awg (пусто = авто; если не
//	                   найден — режим host)
//	AWGADM_CONF        путь к awg0.conf: в контейнере или на хосте
//	AWGADM_DIR         каталог панели, по умолчанию /opt/awg-admin
//	AWGADM_ADDR        адрес прослушивания, по умолчанию :8443
//	AWGADM_PUBLIC_IP   публичный IP локальной ноды для endpoint в конфигах
package main

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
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
	dir        string
	dataDir    string
	passFile   string
	auditFile  string
	certFile   string
	keyFile    string
	sshKeyFile string
	listenAddr string
)

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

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

// ---------- ноды ----------

// Node — один сервер AmneziaWG (локальный или доступный по SSH).
type Node struct {
	// конфигурация (хранится в nodes.json)
	ID        string `json:"id"`        // короткое имя: local, fr1, ...
	Title     string `json:"title"`     // человекочитаемое имя
	SSH       string `json:"ssh"`       // "" = локально; иначе [user@]host[:port]
	Container string `json:"container"` // имя контейнера (режим docker)
	Conf      string `json:"conf"`      // путь к awg0.conf (пусто = по умолчанию)
	PublicIP  string `json:"public_ip"` // override публичного IP
	Mode      string `json:"mode"`      // docker|host (заполняется пробником)

	mu      sync.Mutex         // сериализует операции на ноде
	clients map[string]*Client // pubkey -> client

	cacheMu sync.Mutex // кэш публичного ключа и IP (отдельно от mu!)
	pubKey  string     // кэш публичного ключа сервера
	ip      string     // кэш публичного IP
}

// sshTarget разбирает n.SSH вида [user@]host[:port].
func (n *Node) sshTarget() (string, string) {
	s := n.SSH
	target := s
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if _, p, err := net.SplitHostPort(s); err == nil {
		return target, p
	}
	return target, ""
}

// shellJoin собирает argv в одну shell-команду с безопасным квотированием
// (чтобы удалённый sh не съедал экранирование типа \t в --format docker).
func shellJoin(argv []string) string {
	var sb strings.Builder
	for i, a := range argv {
		if i > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteString("'")
		sb.WriteString(strings.ReplaceAll(a, "'", `'"'"'`))
		sb.WriteString("'")
	}
	return sb.String()
}

// wrap добавляет к команде SSH-обёртку, если нода удалённая.
// Для SSH вся команда передаётся одним аргументом (shellJoin), чтобы
// удалённый shell получил её с сохранением квотирования.
func (n *Node) wrap(argv ...string) []string {
	if n.SSH == "" {
		return argv
	}
	target, port := n.sshTarget()
	args := []string{"-i", sshKeyFile, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
		"-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=" + filepath.Join(dataDir, "known_hosts")}
	if port != "" {
		args = append(args, "-p", port)
	}
	return append(args, target, shellJoin(argv))
}

// exec выполняет команду на ноде: локально или через SSH.
func (n *Node) exec(timeout time.Duration, name string, args ...string) (string, error) {
	if n.SSH == "" {
		return run(timeout, name, args...)
	}
	full := append([]string{name}, args...)
	return run(timeout, "ssh", n.wrap(full...)...)
}

// execSh выполняет shell-команду там, где живёт awg: в контейнере или на хосте ноды.
func (n *Node) execSh(timeout time.Duration, shellCmd string) (string, error) {
	if n.Mode == "docker" {
		return n.exec(timeout, "docker", append([]string{"exec", n.Container, "sh", "-c", shellCmd})...)
	}
	return n.exec(timeout, "sh", "-c", shellCmd)
}

// execShStdin — то же, но с данными на stdin (для awg pubkey).
func (n *Node) execShStdin(timeout time.Duration, stdin, shellCmd string) (string, error) {
	if n.Mode == "docker" {
		if n.SSH == "" {
			return runStdin(timeout, stdin, "docker", "exec", "-i", n.Container, "sh", "-c", shellCmd)
		}
		return runStdin(timeout, stdin, "ssh", n.wrap("docker", "exec", "-i", n.Container, "sh", "-c", shellCmd)...)
	}
	if n.SSH == "" {
		return runStdin(timeout, stdin, "sh", "-c", shellCmd)
	}
	return runStdin(timeout, stdin, "ssh", n.wrap("sh", "-c", shellCmd)...)
}

// writeFile записывает содержимое в файл там, где живёт конфиг ноды.
func (n *Node) writeFile(path string, data []byte) error {
	full := n.wrap("sh", "-c", "cat > "+path+" && chmod 600 "+path)
	if n.Mode == "docker" {
		full = n.wrap("docker", "exec", "-i", n.Container, "sh", "-c", "cat > "+path+" && chmod 600 "+path)
	}
	var cmd *exec.Cmd
	if n.SSH == "" {
		cmd = exec.Command(full[0], full[1:]...)
	} else {
		cmd = exec.Command("ssh", full...)
	}
	cmd.Stdin = strings.NewReader(string(data))
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// confPath возвращает путь к конфигу туннеля с учётом дефолтов.
func (n *Node) confPath() string {
	if n.Conf != "" {
		return n.Conf
	}
	if n.Mode == "docker" {
		return "/opt/amnezia/awg/awg0.conf"
	}
	return "/etc/amneziawg/awg0.conf"
}

// clientsTablePath — файл имён клиентов Amnezia (может отсутствовать).
func (n *Node) clientsTablePath() string {
	return filepath.Dir(n.confPath()) + "/clientsTable"
}

// nodeDir — каталог данных ноды (база клиентов, бэкапы).
func (n *Node) nodeDir() string {
	return filepath.Join(dataDir, "nodes", n.ID)
}

// probe определяет режим ноды и контейнер (автодетект по docker ps).
// Для SSH-нод всё определяется удалённо. Возвращает ошибку, если нода
// недоступна или awg не найден.
func (n *Node) probe() error {
	container := n.Container
	if container == "" {
		c, err := detectAwgContainer(n.exec)
		if err != nil {
			return err
		}
		container = c
	}
	if container != "" {
		if _, err := n.exec(8*time.Second, "docker", "exec", container, "sh", "-c", "command -v awg"); err != nil {
			return fmt.Errorf("в контейнере %s нет awg: %v", container, err)
		}
		n.Mode, n.Container = "docker", container
		return nil
	}
	if _, err := n.exec(8*time.Second, "sh", "-c", "command -v awg && command -v awg-quick"); err != nil {
		return fmt.Errorf("на ноде нет amneziawg-tools (awg, awg-quick)")
	}
	n.Mode = "host"
	return nil
}

// detectAwgContainer ищет контейнер с awg через переданную exec-функцию
// (работает и локально, и по SSH).
func detectAwgContainer(exec func(time.Duration, string, ...string) (string, error)) (string, error) {
	out, err := exec(8*time.Second, "docker", "ps", "--format", "{{.Names}}\t{{.Image}}\t{{.Command}}")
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
		if _, err := exec(6*time.Second, "docker", "exec", f[0], "sh", "-c", "command -v awg"); err != nil {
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
		log.Printf("ВНИМАНИЕ: несколько контейнеров с awg: %s — беру %s (уточните имя контейнера в настройках ноды)", strings.Join(cand, ", "), cand[0])
	}
	return cand[0], nil
}

// publicIP возвращает публичный IP ноды для endpoint в конфигах клиентов.
func (n *Node) publicIP() string {
	n.cacheMu.Lock()
	defer n.cacheMu.Unlock()
	if n.PublicIP != "" {
		return n.PublicIP
	}
	if n.ip != "" {
		return n.ip
	}
	out, err := n.exec(8*time.Second, "curl", "-4", "-s", "--max-time", "5", "ifconfig.me")
	if err == nil && net.ParseIP(out) != nil && !strings.Contains(out, ":") {
		n.ip = out
		return out
	}
	n.ip = "127.0.0.1"
	log.Printf("ВНИМАНИЕ: публичный IP ноды %s не определён, задайте в настройках ноды", n.ID)
	return n.ip
}

// ---------- реестр нод ----------

var (
	nodesMu sync.Mutex
	nodes   = map[string]*Node{}
)

func nodesConfigFile() string { return filepath.Join(dataDir, "nodes.json") }

// saveNodes пишет конфигурацию нод (без рантайм-полей).
func saveNodes() {
	nodesMu.Lock()
	defer nodesMu.Unlock()
	var list []*Node
	for _, n := range nodes {
		list = append(list, n)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	data, _ := json.MarshalIndent(list, "", "  ")
	tmp := nodesConfigFile() + ".tmp"
	os.WriteFile(tmp, data, 0o600)
	os.Rename(tmp, nodesConfigFile())
}

// loadNodes читает nodes.json; при первом запуске создаёт локальную ноду
// из переменных окружения и переносит старый clients.json.
func loadNodes() error {
	nodesMu.Lock()
	defer nodesMu.Unlock()

	data, err := os.ReadFile(nodesConfigFile())
	if err == nil {
		var list []Node
		if json.Unmarshal(data, &list) == nil {
			for i := range list {
				n := &list[i]
				n.clients = map[string]*Client{}
				n.loadDB()
				nodes[n.ID] = n
			}
		}
	}
	if len(nodes) > 0 {
		return nil
	}

	// первый запуск: локальная нода из env
	local := &Node{ID: "local", Title: "Локальный сервер", clients: map[string]*Client{}}
	local.Container = os.Getenv("AWGADM_CONTAINER")
	if local.Container == "" {
		if c, err := detectAwgContainer(func(t time.Duration, name string, args ...string) (string, error) {
			return run(t, name, args...)
		}); err == nil {
			local.Container = c
		}
	}
	if local.Container != "" {
		local.Mode = "docker"
	} else {
		local.Mode = "host"
	}
	local.Conf = os.Getenv("AWGADM_CONF")
	local.PublicIP = os.Getenv("AWGADM_PUBLIC_IP")
	nodes[local.ID] = local
	os.MkdirAll(local.nodeDir(), 0o700)
	// миграция старой базы
	old := filepath.Join(dataDir, "clients.json")
	if _, err := os.Stat(old); err == nil {
		os.Rename(old, filepath.Join(local.nodeDir(), "clients.json"))
	}
	local.loadDB()
	saveNodesUnlocked()
	return nil
}

func saveNodesUnlocked() {
	var list []*Node
	for _, n := range nodes {
		list = append(list, n)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	data, _ := json.MarshalIndent(list, "", "  ")
	tmp := nodesConfigFile() + ".tmp"
	os.WriteFile(tmp, data, 0o600)
	os.Rename(tmp, nodesConfigFile())
}

// getNode возвращает ноду по id ("local" по умолчанию).
func getNode(id string) (*Node, error) {
	nodesMu.Lock()
	defer nodesMu.Unlock()
	if id == "" {
		id = "local"
	}
	n, ok := nodes[id]
	if !ok {
		return nil, fmt.Errorf("нода %q не найдена", id)
	}
	return n, nil
}

func listNodes() []*Node {
	nodesMu.Lock()
	defer nodesMu.Unlock()
	var list []*Node
	for _, n := range nodes {
		list = append(list, n)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	return list
}

var nodeIDRe = regexp.MustCompile(`^[a-z0-9_-]{1,24}$`)

// addNode создаёт ноду и проверяет доступность (пробник).
func addNode(id, title, ssh, container, conf, publicIP string) (*Node, error) {
	id = strings.ToLower(strings.TrimSpace(id))
	if !nodeIDRe.MatchString(id) {
		return nil, fmt.Errorf("id ноды: 1-24 символа [a-z0-9_-]")
	}
	if strings.TrimSpace(title) == "" {
		title = id
	}
	ssh = strings.TrimSpace(ssh)
	if ssh != "" && !regexp.MustCompile(`^[A-Za-z0-9._-]+(@[A-Za-z0-9._-]+)?(:\d+)?$`).MatchString(ssh) {
		return nil, fmt.Errorf("SSH: формат [user@]host[:port]")
	}
	nodesMu.Lock()
	if _, exists := nodes[id]; exists {
		nodesMu.Unlock()
		return nil, fmt.Errorf("нода %q уже есть", id)
	}
	nodesMu.Unlock()

	n := &Node{ID: id, Title: title, SSH: ssh, Container: container, Conf: conf, PublicIP: publicIP,
		clients: map[string]*Client{}}
	if err := n.probe(); err != nil {
		return nil, fmt.Errorf("пробник: %v", err)
	}
	nodesMu.Lock()
	nodes[id] = n
	nodesMu.Unlock()
	os.MkdirAll(n.nodeDir(), 0o700)
	n.saveDB()
	saveNodes()
	go n.accountLoop()
	audit("добавлена нода %q (%s, режим %s)", id, map[bool]string{true: "local", false: n.SSH}[n.SSH == ""], n.Mode)
	return n, nil
}

func deleteNode(id string) error {
	if id == "local" {
		return fmt.Errorf("локальную ноду удалить нельзя")
	}
	nodesMu.Lock()
	n, ok := nodes[id]
	if !ok {
		nodesMu.Unlock()
		return fmt.Errorf("нода не найдена")
	}
	delete(nodes, id)
	nodesMu.Unlock()
	saveNodes()
	os.RemoveAll(n.nodeDir())
	audit("удалена нода %q", id)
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

	// лимиты трафика и срок (фаза 2)
	LimitType    string `json:"limit_type,omitempty"`    // "", "month", "total"
	LimitBytes   int64  `json:"limit_bytes,omitempty"`   // 0 = без лимита объёма
	ExpiresAt    int64  `json:"expires_at,omitempty"`    // unix ts, 0 = без срока
	TotalBytes   int64  `json:"total_bytes"`             // rx+tx суммарно
	MonthBytes   int64  `json:"month_bytes"`             // rx+tx за месяц
	MonthKey     string `json:"month_key,omitempty"`     // "2006-01"
	LimitBlocked bool   `json:"limit_blocked,omitempty"` // заблокирован автоматически из-за лимита

	// лимиты скорости (фаза 6), Мбит/с, 0 = без лимита
	RateDown int `json:"rate_down,omitempty"` // сервер -> клиент
	RateUp   int `json:"rate_up,omitempty"`   // клиент -> сервер

	// рантайм-состояние для учёта дельт (не сериализуется)
	lastRx uint64
	lastTx uint64
	seen   bool
}

func (n *Node) dbFile() string { return filepath.Join(n.nodeDir(), "clients.json") }

func (n *Node) loadDB() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.clients = map[string]*Client{}
	data, err := os.ReadFile(n.dbFile())
	if err != nil {
		return
	}
	var list []Client
	if json.Unmarshal(data, &list) == nil {
		for i := range list {
			c := list[i]
			n.clients[c.PubKey] = &c
		}
	}
}

func (n *Node) saveDB() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.saveDBLocked()
}

func (n *Node) saveDBLocked() {
	list := []*Client{}
	for _, c := range n.clients {
		list = append(list, c)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].IP < list[j].IP })
	data, _ := json.MarshalIndent(list, "", "  ")
	os.MkdirAll(n.nodeDir(), 0o700)
	tmp := n.dbFile() + ".tmp"
	os.WriteFile(tmp, data, 0o600)
	os.Rename(tmp, n.dbFile())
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

// ---------- защита логина от перебора ----------

var (
	loginMu sync.Mutex
	logins  = map[string]*loginGuard{}
)

type loginGuard struct {
	fails     int
	lockUntil time.Time
}

// loginCheck возвращает ошибку, если с этого IP идёт перебор: после 5
// неудачных попыток вход блокируется на 10 минут.
func loginCheck(ip string) error {
	loginMu.Lock()
	defer loginMu.Unlock()
	g, ok := logins[ip]
	if !ok {
		g = &loginGuard{}
		logins[ip] = g
	}
	if time.Now().Before(g.lockUntil) {
		return fmt.Errorf("слишком много попыток, подожди %d мин", int(time.Until(g.lockUntil).Minutes())+1)
	}
	return nil
}

func loginFail(ip string) {
	loginMu.Lock()
	defer loginMu.Unlock()
	g := logins[ip]
	if g == nil {
		g = &loginGuard{}
		logins[ip] = g
	}
	g.fails++
	if g.fails >= 5 {
		g.lockUntil = time.Now().Add(10 * time.Minute)
		g.fails = 0
	}
}

func loginOK(ip string) {
	loginMu.Lock()
	delete(logins, ip)
	loginMu.Unlock()
}

// secretPath загружает или генерирует секретный префикс URL: панель и API
// отвечают только по адресу /<secret>/... (защита от сканеров и перебора).
func secretPath() string {
	if p := envOr("AWGADM_PATH", ""); p != "" {
		return "/" + strings.Trim(p, "/")
	}
	f := filepath.Join(dataDir, "secret_path")
	if b, err := os.ReadFile(f); err == nil && strings.TrimSpace(string(b)) != "" {
		return "/" + strings.Trim(strings.TrimSpace(string(b)), "/")
	}
	b := make([]byte, 12)
	rand.Read(b)
	p := hex.EncodeToString(b)
	os.WriteFile(f, []byte(p+"\n"), 0o600)
	return "/" + p
}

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

func (n *Node) readConf() (*serverConf, error) {
	raw, err := n.execSh(10*time.Second, "cat "+n.confPath())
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

func peerBlock(raw, pubkey string) string {
	_, blocks := splitPeers(raw)
	for _, b := range blocks {
		if peerPubKey(b) == pubkey {
			return b
		}
	}
	return ""
}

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

// backupConf сохраняет текущий конфиг ноды в её каталог backups.
func (n *Node) backupConf() {
	ts := time.Now().Format("20060102-150405")
	dst := filepath.Join(n.nodeDir(), "backups", "awg0-"+ts+".conf")
	os.MkdirAll(filepath.Dir(dst), 0o700)
	if n.Mode == "docker" {
		n.exec(12*time.Second, "docker", "cp", n.Container+":"+n.confPath(), dst)
		return
	}
	// host-режим через SSH: забираем файл scp
	if n.SSH != "" {
		target, port := n.sshTarget()
		args := []string{"-i", sshKeyFile, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
			"-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=" + filepath.Join(dataDir, "known_hosts")}
		if port != "" {
			args = append(args, "-P", port)
		}
		args = append(args, target+":"+n.confPath(), dst)
		run(15*time.Second, "scp", args...)
		return
	}
	run(10*time.Second, "cp", n.confPath(), dst)
}

// applyConf применяет конфиг из файла в рантайм без разрыва сессий.
func (n *Node) applyConf() error {
	_, err := n.execSh(15*time.Second, "awg-quick strip "+n.confPath()+" | awg syncconf awg0 /dev/stdin")
	return err
}

// ---------- рантайм-состояние ----------

type peerState struct {
	Handshake time.Time
	Rx        int64
	Tx        int64
	Endpoint  string
}

func (n *Node) runtimePeers() map[string]peerState {
	out, err := n.execSh(10*time.Second, "awg show awg0 dump")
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
func (n *Node) serverPubKey() string {
	n.cacheMu.Lock()
	if n.pubKey != "" {
		n.cacheMu.Unlock()
		return n.pubKey
	}
	n.cacheMu.Unlock()
	out, err := n.execSh(5*time.Second, "cat "+filepath.Dir(n.confPath())+"/wireguard_server_public_key.key 2>/dev/null")
	if err == nil && strings.TrimSpace(out) != "" && !strings.Contains(out, " ") {
		n.cacheMu.Lock()
		n.pubKey = strings.TrimSpace(out)
		n.cacheMu.Unlock()
		return n.pubKey
	}
	sc, err := n.readConf()
	if err != nil || sc.privKey == "" {
		return ""
	}
	pub, err := n.execShStdin(10*time.Second, sc.privKey+"\n", "awg pubkey")
	if err != nil {
		return ""
	}
	n.cacheMu.Lock()
	n.pubKey = pub
	n.cacheMu.Unlock()
	return pub
}

// amneziaNames: pubkey -> имя из clientsTable (клиенты, созданные через приложение Amnezia).
func (n *Node) amneziaNames() map[string]string {
	out, err := n.execSh(5*time.Second, "cat "+n.clientsTablePath())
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

// ---------- статус ----------

type clientStatus struct {
	PubKey       string `json:"pubkey"`
	Name         string `json:"name"`
	IP           string `json:"ip"`
	Enabled      bool   `json:"enabled"`
	Online       bool   `json:"online"`
	Handshake    int64  `json:"handshake"`
	Rx           int64  `json:"rx"`
	Tx           int64  `json:"tx"`
	Config       bool   `json:"config"`
	Created      string `json:"created"`
	LimitType    string `json:"limit_type"`
	LimitBytes   int64  `json:"limit_bytes"`
	ExpiresAt    int64  `json:"expires_at"`
	TotalBytes   int64  `json:"total_bytes"`
	MonthBytes   int64  `json:"month_bytes"`
	LimitBlocked bool   `json:"limit_blocked"`
	RateDown     int    `json:"rate_down"`
	RateUp       int    `json:"rate_up"`
}

type statusResp struct {
	OK      bool           `json:"ok"`
	Server  map[string]any `json:"server"`
	Clients []clientStatus `json:"clients"`
	Log     []string       `json:"log"`
}

func (n *Node) status() statusResp {
	resp := statusResp{OK: true, Server: map[string]any{}}
	if n.Mode == "" {
		if err := n.probe(); err != nil {
			resp.OK = false
			resp.Server["error"] = "нода недоступна: " + err.Error()
			return resp
		}
		saveNodes()
	}
	resp.Server["node"] = n.ID
	resp.Server["title"] = n.Title
	sc, err := n.readConf()
	if err != nil {
		resp.OK = false
		resp.Server["error"] = err.Error()
		return resp
	}
	rt := n.runtimePeers()
	names := n.amneziaNames()

	resp.Server["pubkey"] = n.serverPubKey()
	resp.Server["endpoint"] = fmt.Sprintf("%s:%d", n.publicIP(), sc.port)
	resp.Server["subnet"] = sc.address
	resp.Server["port"] = sc.port
	resp.Server["peers"] = len(sc.peerKeys)
	online := 0
	for _, ps := range rt {
		if !ps.Handshake.IsZero() && time.Since(ps.Handshake) < 3*time.Minute {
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
		n.mu.Lock()
		if c := n.clients[pk]; c != nil {
			fillCS(&cs, c)
		}
		n.mu.Unlock()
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
	n.mu.Lock()
	var disabled []*Client
	for _, c := range n.clients {
		if !c.Enabled {
			disabled = append(disabled, c)
		}
	}
	n.mu.Unlock()
	sort.Slice(disabled, func(i, j int) bool { return disabled[i].IP < disabled[j].IP })
	for _, c := range disabled {
		cs := clientStatus{PubKey: c.PubKey, Enabled: false, Handshake: -1}
		fillCS(&cs, c)
		resp.Clients = append(resp.Clients, cs)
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

func (n *Node) genKeypair() (priv, pub string, err error) {
	priv, err = n.execSh(10*time.Second, "awg genkey")
	if err != nil {
		return "", "", err
	}
	pub, err = n.execShStdin(10*time.Second, priv+"\n", "awg pubkey")
	if err != nil {
		return "", "", err
	}
	return priv, pub, nil
}

func (n *Node) genPSK() (string, error) {
	return n.execSh(10*time.Second, "awg genpsk")
}

// allocIP находит свободный IP в подсети сервера. Вызывается под n.mu.
func (n *Node) allocIP(sc *serverConf) (string, error) {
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
	for _, c := range n.clients {
		used[c.IP] = true
	}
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
func (n *Node) clientConfig(sc *serverConf, c *Client) string {
	var sb strings.Builder
	sb.WriteString("[Interface]\n")
	sb.WriteString("PrivateKey = " + c.PrivKey + "\n")
	sb.WriteString(fmt.Sprintf("Address = %s/32\n", c.IP))
	sb.WriteString("DNS = 1.1.1.1\n")
	for _, kv := range sc.obf {
		sb.WriteString(kv[0] + " = " + kv[1] + "\n")
	}
	sb.WriteString("\n[Peer]\n")
	sb.WriteString("PublicKey = " + n.serverPubKey() + "\n")
	sb.WriteString("PresharedKey = " + c.PSK + "\n")
	sb.WriteString("AllowedIPs = 0.0.0.0/0\n")
	sb.WriteString(fmt.Sprintf("Endpoint = %s:%d\n", n.publicIP(), sc.port))
	sb.WriteString("PersistentKeepalive = 25\n")
	return sb.String()
}

// createClient создаёт клиента: ключи, IP, запись в конфиг (если включён),
// применение в рантайме. Выключенный клиент хранит блок у себя в БД и в
// конфиг не попадает — доступ сразу не работает, включение раздаёт потом.
// Возвращает клиента, текст конфига и vpn://-ссылку для Amnezia.
func (n *Node) createClient(name string, enabled bool) (*Client, string, string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !nameRe.MatchString(name) {
		return nil, "", "", fmt.Errorf("имя: 1-40 символов (буквы, цифры, пробел, _ . -)")
	}
	sc, err := n.readConf()
	if err != nil {
		return nil, "", "", err
	}
	priv, pub, err := n.genKeypair()
	if err != nil {
		return nil, "", "", fmt.Errorf("генерация ключей: %v", err)
	}
	psk, err := n.genPSK()
	if err != nil {
		return nil, "", "", fmt.Errorf("генерация PSK: %v", err)
	}
	ip, err := n.allocIP(sc)
	if err != nil {
		return nil, "", "", err
	}
	for _, c := range n.clients {
		if c.Name == name {
			return nil, "", "", fmt.Errorf("клиент с именем %q уже есть", name)
		}
	}

	block := fmt.Sprintf("[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s/32\n\n", pub, psk, ip)
	if enabled {
		n.backupConf()
		if err := n.writeFile(n.confPath(), []byte(strings.TrimRight(sc.raw, "\n")+"\n\n"+block)); err != nil {
			return nil, "", "", fmt.Errorf("запись конфига: %v", err)
		}
		if err := n.applyConf(); err != nil {
			return nil, "", "", fmt.Errorf("применение конфига: %v", err)
		}
	}
	c := &Client{
		Name: name, PubKey: pub, PrivKey: priv, PSK: psk, IP: ip,
		Created: time.Now().Format("2006-01-02 15:04"), Enabled: enabled,
	}
	if !enabled {
		c.Block = block
	}
	n.clients[pub] = c
	n.saveDBLocked()
	if enabled {
		audit("[%s] добавлен клиент %q (%s, %s)", n.ID, name, pub, ip)
	} else {
		audit("[%s] создан (выключен) клиент %q (%s, %s)", n.ID, name, pub, ip)
	}
	return c, n.clientConfig(sc, c), n.vpnLink(sc, c), nil
}

// addBatch массово создаёт клиентов по шаблону prefix+номер и возвращает
// zip-архив с конфигами и сводкой. При ошибке посередине созданные ранее
// клиенты остаются, в архив добавляется ERRORS.txt.
func (n *Node) addBatch(prefix string, count int, enabled bool) ([]byte, int, error) {
	if !nameRe.MatchString(prefix) || len(prefix) > 36 {
		return nil, 0, fmt.Errorf("префикс: 1-36 символов (буквы, цифры, пробел, _ . -)")
	}
	if count < 1 || count > 50 {
		return nil, 0, fmt.Errorf("количество: 1-50")
	}
	buf := &bytes.Buffer{}
	zw := zip.NewWriter(buf)
	var summary, links strings.Builder
	created := 0
	for i := 1; i <= count; i++ {
		name := fmt.Sprintf("%s%d", prefix, i)
		c, cfg, vpn, err := n.createClient(name, enabled)
		if err != nil {
			f, _ := zw.Create("ERRORS.txt")
			fmt.Fprintf(f, "остановлено на %q: %v\nсоздано до остановки: %d\n", name, err, created)
			audit("[%s] массовое создание %q остановлено: %v (создано %d)", n.ID, prefix, err, created)
			break
		}
		f, _ := zw.Create(name + ".conf")
		f.Write([]byte(cfg))
		fmt.Fprintf(&summary, "%-24s %s\n", name, c.IP)
		fmt.Fprintf(&links, "%s: %s\n", name, vpn)
		created++
	}
	f, _ := zw.Create("_сводка.txt")
	f.Write([]byte("клиент                ip туннеля\n" + summary.String()))
	f, _ = zw.Create("_vpn-ссылки.txt")
	f.Write([]byte("ссылки для импорта в приложение Amnezia:\n" + links.String()))
	zw.Close()
	return buf.Bytes(), created, nil
}

// setEnabled включает/выключает клиента (убирает/возвращает блок в конфиге).
func (n *Node) setEnabled(pub string, enabled bool) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	sc, err := n.readConf()
	if err != nil {
		return err
	}
	c := n.clients[pub]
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
	n.backupConf()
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
	if err := n.writeFile(n.confPath(), []byte(newRaw)); err != nil {
		return fmt.Errorf("запись конфига: %v", err)
	}
	if err := n.applyConf(); err != nil {
		return fmt.Errorf("применение конфига: %v", err)
	}
	c.Enabled = enabled
	if enabled {
		c.LimitBlocked = false
	}
	n.saveDBLocked()
	if enabled {
		audit("[%s] разблокирован клиент %q (%s)", n.ID, c.Name, pub)
	} else {
		audit("[%s] заблокирован клиент %q (%s)", n.ID, c.Name, pub)
	}
	return nil
}

func (n *Node) deleteClient(pub string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	sc, err := n.readConf()
	if err != nil {
		return err
	}
	c := n.clients[pub]
	name := pub
	if c != nil {
		name = c.Name
	}
	n.backupConf()
	newRaw := removePeer(sc.raw, pub)
	if err := n.writeFile(n.confPath(), []byte(newRaw)); err != nil {
		return fmt.Errorf("запись конфига: %v", err)
	}
	if err := n.applyConf(); err != nil {
		return fmt.Errorf("применение конфига: %v", err)
	}
	delete(n.clients, pub)
	n.saveDBLocked()
	audit("[%s] удалён клиент %q (%s)", n.ID, name, pub)
	return nil
}

func (n *Node) renameClient(pub, name string) error {
	if !nameRe.MatchString(name) {
		return fmt.Errorf("имя: 1-40 символов (буквы, цифры, пробел, _ . -)")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	c := n.clients[pub]
	if c == nil {
		return fmt.Errorf("клиент не найден в базе панели")
	}
	old := c.Name
	c.Name = name
	n.saveDBLocked()
	audit("[%s] переименован клиент %q -> %q", n.ID, old, name)
	return nil
}

// getClientConfig выдаёт конфиг существующего клиента из БД панели.
func (n *Node) getClientConfig(pub string) (string, error) {
	n.mu.Lock()
	c := n.clients[pub]
	n.mu.Unlock()
	if c == nil || c.PrivKey == "" {
		return "", fmt.Errorf("конфиг недоступен: клиент создан вне панели (ключ только на устройстве)")
	}
	sc, err := n.readConf()
	if err != nil {
		return "", err
	}
	return n.clientConfig(sc, c), nil
}

// ---------- HTTP ----------

//go:embed index.html
var indexHTML []byte

//go:embed qrcode.js
var qrJS []byte

// ---------- vpn:// ссылка для приложения Amnezia (формат AmneziaVPN) ----------

// vpnLink собирает vpn://-ссылку для импорта в приложение Amnezia:
// JSON-документ упакован как qCompress (4 байта длины + zlib) и
// закодирован base64url без паддинга.
func (n *Node) vpnLink(sc *serverConf, c *Client) string {
	params := map[string]string{}
	for _, kv := range sc.obf {
		params[kv[0]] = kv[1]
	}
	host := n.publicIP()
	conf := n.clientConfig(sc, c)
	subnet, cidr := "10.8.1.0", 24
	if _, ipnet, err := net.ParseCIDR(sc.address); err == nil {
		subnet = ipnet.IP.Mask(ipnet.Mask).String()
		ones, _ := ipnet.Mask.Size()
		cidr = ones
	}
	client := map[string]any{
		"config": conf, "hostName": host, "port": sc.port, "client_ip": c.IP,
		"client_priv_key": c.PrivKey, "client_pub_key": c.PubKey,
		"server_pub_key": n.serverPubKey(), "psk_key": c.PSK, "clientId": c.PubKey,
		"allowed_ips": []string{"0.0.0.0/0", "::/0"}, "persistent_keep_alive": "25",
		"mtu": "1376",
	}
	for k, v := range params {
		client[k] = v
	}
	lastCfg, _ := json.Marshal(client)
	awg := map[string]any{
		"port": strconv.Itoa(sc.port), "transport_proto": "udp", "protocol_version": "1.5",
		"subnet_address": subnet, "subnet_cidr": strconv.Itoa(cidr),
		"last_config": string(lastCfg),
	}
	for k, v := range params {
		awg[k] = v
	}
	doc := map[string]any{
		"format_version": 1, "description": n.ID, "hostName": host,
		"containers":       []any{map[string]any{"container": "amnezia-awg2", "awg": awg}},
		"defaultContainer": "amnezia-awg2",
		"dns1":             "1.1.1.1",
	}
	raw, _ := json.Marshal(doc)
	var packed bytes.Buffer
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(raw)))
	packed.Write(lenBuf[:])
	zw := zlib.NewWriter(&packed)
	zw.Write(raw)
	zw.Close()
	return "vpn://" + base64.RawURLEncoding.EncodeToString(packed.Bytes())
}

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

// nodeFromReq возвращает ноду из параметра node (по умолчанию local).
func nodeFromReq(r *http.Request) (*Node, error) {
	return getNode(r.FormValue("node"))
}

func main() {
	dir = envOr("AWGADM_DIR", "/opt/awg-admin")
	dataDir = dir + "/data"
	passFile = dataDir + "/admin.pass"
	auditFile = dataDir + "/audit.log"
	certFile = dir + "/cert.pem"
	keyFile = dir + "/key.pem"
	sshKeyFile = filepath.Join(dataDir, "id_ed25519")
	listenAddr = envOr("AWGADM_ADDR", ":8443")
	os.MkdirAll(dataDir, 0o700)
	os.MkdirAll(filepath.Join(dataDir, "nodes"), 0o700)

	// SSH-ключ панели для доступа к удалённым нодам
	if _, err := os.Stat(sshKeyFile); os.IsNotExist(err) {
		run(30*time.Second, "ssh-keygen", "-t", "ed25519", "-N", "", "-f", sshKeyFile, "-C", "awg-admin")
	}

	if err := loadNodes(); err != nil {
		log.Fatalf("nodes: %v", err)
	}
	for _, n := range listNodes() {
		if n.Mode == "" {
			if err := n.probe(); err != nil {
				log.Printf("нода %s недоступна: %v (настройки — в разделе «Ноды»)", n.ID, err)
			}
		}
		go n.accountLoop()
		log.Printf("нода %s: режим %s, конфиг %s", n.ID, n.Mode, n.confPath())
	}
	saveNodes()
	loadBotCfg()
	go botLoop()
	log.Printf("ноды загружены")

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

	basePath := secretPath()
	cookiePath := basePath
	if cookiePath == "" {
		cookiePath = "/"
	}
	log.Printf("панель доступна по пути %s (переопределяется AWGADM_PATH)", basePath+"/")

	mux := http.NewServeMux()

	mux.HandleFunc("/qrcode.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Write(qrJS)
	})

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
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		if err := loginCheck(ip); err != nil {
			writeJSON(w, 429, msgResult(err))
			return
		}
		r.ParseForm()
		if checkPassword(r.PostForm.Get("password")) {
			loginOK(ip)
			http.SetCookie(w, &http.Cookie{
				Name: "awgadm_sess", Value: newSession(), Path: cookiePath,
				HttpOnly: true, MaxAge: 86400, SameSite: http.SameSiteLaxMode,
			})
			writeJSON(w, 200, map[string]string{"message": "ok"})
			return
		}
		loginFail(ip)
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
		n, err := nodeFromReq(r)
		if err != nil {
			writeJSON(w, 400, msgResult(err))
			return
		}
		writeJSON(w, 200, n.status())
	})

	mux.HandleFunc("/api/nodes", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			writeJSON(w, 401, msgResult(fmt.Errorf("unauthorized")))
			return
		}
		type nodeInfo struct {
			ID        string `json:"id"`
			Title     string `json:"title"`
			SSH       string `json:"ssh"`
			Mode      string `json:"mode"`
			Container string `json:"container"`
			Endpoint  string `json:"endpoint"`
		}
		var infos []nodeInfo
		for _, n := range listNodes() {
			ni := nodeInfo{ID: n.ID, Title: n.Title, SSH: n.SSH, Mode: n.Mode, Container: n.Container}
			if n.Mode != "" {
				if sc, err := n.readConf(); err == nil {
					ni.Endpoint = fmt.Sprintf("%s:%d", n.publicIP(), sc.port)
				}
			}
			infos = append(infos, ni)
		}
		pub, _ := os.ReadFile(sshKeyFile + ".pub")
		writeJSON(w, 200, map[string]any{"nodes": infos, "sshpubkey": strings.TrimSpace(string(pub))})
	})

	mux.HandleFunc("/api/nodes/add", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) || !sameOrigin(r) {
			writeJSON(w, 403, msgResult(fmt.Errorf("forbidden")))
			return
		}
		r.ParseForm()
		n, err := addNode(r.PostForm.Get("id"), r.PostForm.Get("title"), r.PostForm.Get("ssh"),
			r.PostForm.Get("container"), r.PostForm.Get("conf"), r.PostForm.Get("public_ip"))
		if err != nil {
			writeJSON(w, 400, msgResult(err))
			return
		}
		writeJSON(w, 200, map[string]string{"message": "нода добавлена: " + n.ID})
	})

	mux.HandleFunc("/api/nodes/del", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) || !sameOrigin(r) {
			writeJSON(w, 403, msgResult(fmt.Errorf("forbidden")))
			return
		}
		r.ParseForm()
		if err := deleteNode(strings.TrimSpace(r.PostForm.Get("id"))); err != nil {
			writeJSON(w, 400, msgResult(err))
			return
		}
		writeJSON(w, 200, map[string]string{"message": "нода удалена"})
	})

	mux.HandleFunc("/api/add", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) || !sameOrigin(r) {
			writeJSON(w, 403, msgResult(fmt.Errorf("forbidden")))
			return
		}
		r.ParseForm()
		n, err := nodeFromReq(r)
		if err != nil {
			writeJSON(w, 400, msgResult(err))
			return
		}
		c, cfg, vpn, err := n.createClient(strings.TrimSpace(r.PostForm.Get("name")), true)
		if err != nil {
			audit("[%s] ошибка добавления клиента: %v", n.ID, err)
			writeJSON(w, 400, msgResult(err))
			return
		}
		writeJSON(w, 200, map[string]string{"message": "добавлен " + c.Name, "config": cfg, "vpn": vpn})
	})

	mux.HandleFunc("/api/addbatch", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) || !sameOrigin(r) {
			writeJSON(w, 403, msgResult(fmt.Errorf("forbidden")))
			return
		}
		r.ParseForm()
		n, err := nodeFromReq(r)
		if err != nil {
			writeJSON(w, 400, msgResult(err))
			return
		}
		count, _ := strconv.Atoi(r.PostForm.Get("count"))
		enabled := r.PostForm.Get("disabled") != "1"
		data, created, err := n.addBatch(strings.TrimSpace(r.PostForm.Get("prefix")), count, enabled)
		if err != nil {
			writeJSON(w, 400, msgResult(err))
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", "attachment; filename=awg-clients-"+r.PostForm.Get("prefix")+".zip")
		w.Write(data)
		_ = created
	})

	mux.HandleFunc("/api/bot", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			writeJSON(w, 401, msgResult(fmt.Errorf("unauthorized")))
			return
		}
		cfg := currentBotCfg()
		masked := ""
		if cfg.Token != "" {
			if len(cfg.Token) > 8 {
				masked = cfg.Token[:4] + "…" + cfg.Token[len(cfg.Token)-4:]
			} else {
				masked = "задан"
			}
		}
		var chats []string
		for _, c := range cfg.Chats {
			chats = append(chats, strconv.FormatInt(c, 10))
		}
		writeJSON(w, 200, map[string]any{"enabled": cfg.Enabled, "token": masked, "has_token": cfg.Token != "", "chats": strings.Join(chats, ", ")})
	})

	mux.HandleFunc("/api/bot/save", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) || !sameOrigin(r) {
			writeJSON(w, 403, msgResult(fmt.Errorf("forbidden")))
			return
		}
		r.ParseForm()
		cur := currentBotCfg()
		if t := strings.TrimSpace(r.PostForm.Get("token")); t != "" {
			cur.Token = t
		}
		cur.Enabled = r.PostForm.Get("enabled") == "1"
		cur.Chats = nil
		for _, s := range strings.Split(r.PostForm.Get("chats"), ",") {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			id, err := strconv.ParseInt(s, 10, 64)
			if err != nil {
				writeJSON(w, 400, msgResult(fmt.Errorf("chat_id должен быть числом: %q", s)))
				return
			}
			cur.Chats = append(cur.Chats, id)
		}
		if cur.Enabled && (cur.Token == "" || len(cur.Chats) == 0) {
			writeJSON(w, 400, msgResult(fmt.Errorf("для включения бота нужны токен и хотя бы один chat_id")))
			return
		}
		if err := saveBotCfg(cur); err != nil {
			writeJSON(w, 500, msgResult(err))
			return
		}
		audit("настройки бота обновлены (вкл=%v, чатов=%d)", cur.Enabled, len(cur.Chats))
		writeJSON(w, 200, map[string]string{"message": "настройки бота сохранены"})
	})

	mux.HandleFunc("/api/limit", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) || !sameOrigin(r) {
			writeJSON(w, 403, msgResult(fmt.Errorf("forbidden")))
			return
		}
		r.ParseForm()
		n, err := nodeFromReq(r)
		if err != nil {
			writeJSON(w, 400, msgResult(err))
			return
		}
		limitBytes, _ := strconv.ParseInt(r.PostForm.Get("limit_bytes"), 10, 64)
		expiresAt, _ := strconv.ParseInt(r.PostForm.Get("expires_at"), 10, 64)
		rateDown, _ := strconv.Atoi(r.PostForm.Get("rate_down"))
		rateUp, _ := strconv.Atoi(r.PostForm.Get("rate_up"))
		if err := n.setLimit(strings.TrimSpace(r.PostForm.Get("pubkey")), r.PostForm.Get("limit_type"), limitBytes, expiresAt, rateDown, rateUp); err != nil {
			writeJSON(w, 400, msgResult(err))
			return
		}
		writeJSON(w, 200, map[string]string{"message": "лимиты сохранены"})
	})

	mux.HandleFunc("/api/toggle", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) || !sameOrigin(r) {
			writeJSON(w, 403, msgResult(fmt.Errorf("forbidden")))
			return
		}
		r.ParseForm()
		n, err := nodeFromReq(r)
		if err != nil {
			writeJSON(w, 400, msgResult(err))
			return
		}
		enabled := r.PostForm.Get("enabled") == "1"
		if err := n.setEnabled(strings.TrimSpace(r.PostForm.Get("pubkey")), enabled); err != nil {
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
		n, err := nodeFromReq(r)
		if err != nil {
			writeJSON(w, 400, msgResult(err))
			return
		}
		if err := n.deleteClient(strings.TrimSpace(r.PostForm.Get("pubkey"))); err != nil {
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
		n, err := nodeFromReq(r)
		if err != nil {
			writeJSON(w, 400, msgResult(err))
			return
		}
		if err := n.renameClient(strings.TrimSpace(r.PostForm.Get("pubkey")), strings.TrimSpace(r.PostForm.Get("name"))); err != nil {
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
		n, err := nodeFromReq(r)
		if err != nil {
			writeJSON(w, 400, msgResult(err))
			return
		}
		cfg, err := n.getClientConfig(r.URL.Query().Get("pubkey"))
		if err != nil {
			writeJSON(w, 400, msgResult(err))
			return
		}
		sc, err := n.readConf()
		if err != nil {
			writeJSON(w, 400, msgResult(err))
			return
		}
		n.mu.Lock()
		c := n.clients[r.URL.Query().Get("pubkey")]
		n.mu.Unlock()
		vpn := ""
		if c != nil && c.PrivKey != "" {
			vpn = n.vpnLink(sc, c)
		}
		writeJSON(w, 200, map[string]string{"config": cfg, "vpn": vpn})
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

	// сертификат: SAN на публичный IP локальной ноды (или 127.0.0.1)
	if _, err := os.Stat(certFile); os.IsNotExist(err) {
		local, _ := getNode("local")
		sanIP := "127.0.0.1"
		if local != nil {
			sanIP = local.publicIP()
		}
		log.Printf("генерирую самоподписанный сертификат...")
		_, err := run(60*time.Second, "openssl", "req", "-x509", "-newkey", "rsa:2048",
			"-keyout", keyFile, "-out", certFile, "-days", "3650", "-nodes",
			"-subj", "/CN=awg-admin", "-addext", "subjectAltName=IP:"+sanIP)
		if err != nil {
			log.Fatalf("openssl: %v", err)
		}
	}

	log.Printf("awg-admin слушает %s (путь %s/)", listenAddr, basePath)
	handler := http.Handler(mux)
	if basePath != "" {
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != basePath && !strings.HasPrefix(r.URL.Path, basePath+"/") {
				http.NotFound(w, r)
				return
			}
			r2 := r.Clone(r.Context())
			u := *r.URL
			u.Path = strings.TrimPrefix(u.Path, basePath)
			if u.Path == "" {
				u.Path = "/"
			}
			r2.URL = &u
			mux.ServeHTTP(w, r2)
		})
	}
	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Fatal(srv.ListenAndServeTLS(certFile, keyFile))
}

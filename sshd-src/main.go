// Minimal key-only SSH server for the head unit (Android 4.2.2, Linux 3.1.10, ARMv7).
// Root shell, exec, and sftp. No passwords, no port forwarding.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

const maxConns = 8

var shell, keysFile string

func genKey(path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil // never replace an existing host key
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	blk, err := ssh.MarshalPrivateKey(priv, "headunit")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, pem.EncodeToMemory(blk), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func loadKey(path string) (ssh.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(b)
}

func authorized(k ssh.PublicKey) bool {
	b, err := os.ReadFile(keysFile)
	if err != nil {
		return false
	}
	for len(b) > 0 {
		pk, _, _, rest, err := ssh.ParseAuthorizedKey(b)
		if err != nil {
			return false
		}
		if bytes.Equal(pk.Marshal(), k.Marshal()) {
			return true
		}
		b = rest
	}
	return false
}

func ioctl(fd, req uintptr, p unsafe.Pointer) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, req, uintptr(p)); e != 0 {
		return e
	}
	return nil
}

func openPty() (*os.File, *os.File, error) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	var n, z int32
	if err = ioctl(m.Fd(), 0x80045430, unsafe.Pointer(&n)); err == nil { // TIOCGPTN
		err = ioctl(m.Fd(), 0x40045431, unsafe.Pointer(&z)) // TIOCSPTLCK
	}
	if err != nil {
		m.Close()
		return nil, nil, err
	}
	s, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		m.Close()
		return nil, nil, err
	}
	return m, s, nil
}

func setSize(f *os.File, cols, rows uint32) {
	ws := [4]uint16{uint16(rows), uint16(cols), 0, 0}
	ioctl(f.Fd(), 0x5414, unsafe.Pointer(&ws)) // TIOCSWINSZ
}

func session(nc ssh.NewChannel) {
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	env := os.Environ()
	var ptm, pts *os.File
	var cmd *exec.Cmd
	done := make(chan error, 1)
	var outWG sync.WaitGroup

	start := func(c *exec.Cmd) bool {
		c.Env, c.Dir = env, "/"
		if pts != nil {
			c.Stdin, c.Stdout, c.Stderr = pts, pts, pts
			c.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
		} else {
			// Own stdin pipe: Wait must not block on a client that keeps stdin open.
			in, err := c.StdinPipe()
			if err != nil {
				return false
			}
			go func() { io.Copy(in, ch); in.Close() }()
			c.Stdout, c.Stderr = ch, ch.Stderr()
			c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		}
		if err := c.Start(); err != nil {
			fmt.Fprintln(ch.Stderr(), err)
			return false
		}
		if pts != nil {
			pts.Close()
			outWG.Add(1)
			go func() { io.Copy(ch, ptm); outWG.Done() }()
			go io.Copy(ptm, ch)
		}
		go func() { done <- c.Wait() }()
		return true
	}

	for {
		select {
		case r, ok := <-reqs:
			if !ok { // client went away: hang up the session's process group
				if cmd != nil && cmd.Process != nil {
					syscall.Kill(-cmd.Process.Pid, syscall.SIGHUP)
				}
				if ptm != nil {
					ptm.Close()
				}
				return
			}
			res := false
			switch r.Type {
			case "pty-req":
				var p struct {
					Term             string
					Cols, Rows, W, H uint32
					Modes            string
				}
				if ptm == nil && cmd == nil && ssh.Unmarshal(r.Payload, &p) == nil {
					if ptm, pts, err = openPty(); err == nil {
						setSize(ptm, p.Cols, p.Rows)
						env = append(env, "TERM="+p.Term)
						res = true
					} else {
						ptm, pts = nil, nil
						log.Print("pty: ", err)
					}
				}
			case "window-change":
				var p struct{ Cols, Rows, W, H uint32 }
				if ptm != nil && ssh.Unmarshal(r.Payload, &p) == nil {
					setSize(ptm, p.Cols, p.Rows)
					res = true
				}
			case "shell", "exec":
				if cmd != nil {
					break
				}
				var p struct{ Cmd string }
				if r.Type == "exec" {
					if ssh.Unmarshal(r.Payload, &p) != nil {
						break
					}
					cmd = exec.Command(shell, "-c", p.Cmd)
				} else {
					cmd = exec.Command(shell)
				}
				res = start(cmd)
				if !res {
					r.Reply(false, nil)
					return
				}
			case "subsystem":
				var p struct{ Name string }
				if cmd == nil && ssh.Unmarshal(r.Payload, &p) == nil && p.Name == "sftp" {
					r.Reply(true, nil)
					go ssh.DiscardRequests(reqs)
					if srv, err := sftp.NewServer(ch); err == nil {
						srv.Serve()
						srv.Close()
					}
					ch.SendRequest("exit-status", false, make([]byte, 4))
					return
				}
			}
			if r.WantReply {
				r.Reply(res, nil)
			}
		case err := <-done:
			if ptm != nil {
				// Drain output, but do not wait on background children holding the pty.
				w := make(chan struct{})
				go func() { outWG.Wait(); close(w) }()
				select {
				case <-w:
				case <-time.After(500 * time.Millisecond):
				}
				ptm.Close()
			}
			code := uint32(0)
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				if st := ee.Sys().(syscall.WaitStatus); st.Signaled() {
					code = 128 + uint32(st.Signal())
				} else {
					code = uint32(st.ExitStatus())
				}
			} else if err != nil {
				code = 255
			}
			ch.SendRequest("exit-status", false, ssh.Marshal(struct{ C uint32 }{code}))
			return
		}
	}
}

func handle(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	if t, ok := c.(*net.TCPConn); ok {
		t.SetKeepAlive(true)
		t.SetKeepAlivePeriod(30 * time.Second)
	}
	c.SetDeadline(time.Now().Add(30 * time.Second)) // handshake and auth only
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	c.SetDeadline(time.Time{})
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.Prohibited, "not supported")
			continue
		}
		go session(nc)
	}
}

func main() {
	addr := flag.String("listen", ":22", "address")
	host := flag.String("hostkey", "/system/etc/ssh/ssh_host_ed25519_key", "host key")
	gen := flag.Bool("genkey", false, "create the host key if missing, print its fingerprint, exit")
	check := flag.Bool("check", false, "check host key and authorized keys, exit")
	flag.StringVar(&keysFile, "keys", "/system/etc/ssh/authorized_keys", "authorized keys")
	flag.StringVar(&shell, "shell", "/system/bin/sh", "shell")
	flag.Parse()
	log.SetFlags(0)

	if *gen {
		if err := genKey(*host); err != nil {
			log.Fatal(err)
		}
	}
	signer, err := loadKey(*host)
	if err != nil {
		log.Fatal("host key: ", err)
	}
	if *gen {
		fmt.Println(ssh.FingerprintSHA256(signer.PublicKey()))
		return
	}
	if *check {
		b, err := os.ReadFile(keysFile)
		if err != nil {
			log.Fatal(err)
		}
		pk, _, _, _, err := ssh.ParseAuthorizedKey(b)
		if err != nil {
			log.Fatal("authorized keys: ", err)
		}
		fmt.Println("host", ssh.FingerprintSHA256(signer.PublicKey()))
		fmt.Println("user", ssh.FingerprintSHA256(pk))
		return
	}

	cfg := &ssh.ServerConfig{
		MaxAuthTries: 6,
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if authorized(k) {
				return nil, nil
			}
			return nil, errors.New("denied")
		},
	}
	cfg.AddHostKey(signer)

	env := map[string]string{"HOME": "/data", "PATH": "/sbin:/vendor/bin:/system/sbin:/system/bin:/system/xbin"}
	for k, v := range env {
		if k != "PATH" || !strings.Contains(os.Getenv("PATH"), "/system/bin") {
			os.Setenv(k, v)
		}
	}
	l, err := net.Listen("tcp4", *addr)
	if err != nil {
		log.Fatal(err)
	}
	slots := make(chan struct{}, maxConns)
	for {
		c, err := l.Accept()
		if err != nil {
			time.Sleep(time.Second)
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); handle(c, cfg) }()
		default:
			c.Close()
		}
	}
}

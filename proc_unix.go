//go:build !windows

package main

import (
	"errors"
	"log"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// restartSelf becomes the program now installed, keeping the same process so
// service managers don't notice.
func restartSelf() error {
	return syscall.Exec(binPath, append([]string{binPath}, os.Args[1:]...), os.Environ())
}

// startSupervised keeps HAProxy running as a child of hadeck, for containers
// and other places without a service manager.
func (c *Control) startSupervised() error {
	if c.Bin == "" {
		return errors.New("haproxy was not found; install it or pass -haproxy")
	}
	go func() {
		for {
			c.mu.Lock()
			if c.stop {
				c.mu.Unlock()
				return
			}
			if _, err := os.Stat(c.Config); err != nil {
				c.mu.Unlock()
				time.Sleep(200 * time.Millisecond) // nothing applied yet
				continue
			}
			// -db: a configuration hadeck didn't write may say "daemon", and
			// HAProxy would slip away and keep its ports after being replaced.
			cmd := exec.Command(c.Bin, "-W", "-db", "-f", c.Config)
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			err := cmd.Start()
			if err == nil {
				c.proc = cmd
			}
			c.mu.Unlock()
			if err == nil {
				err = cmd.Wait()
			}
			c.mu.Lock()
			c.proc = nil
			stopping := c.stop
			c.mu.Unlock()
			if stopping {
				return
			}
			log.Printf("haproxy stopped (%v); starting it again", err)
			time.Sleep(time.Second)
		}
	}()
	return nil
}

func (c *Control) superviseReload() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.proc == nil {
		return nil // the loop is about to start it with the new file
	}
	return c.proc.Process.Signal(syscall.SIGUSR2)
}

// superviseStop ends HAProxy; the loop starts it again once a config exists.
func (c *Control) superviseStop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.proc != nil {
		c.proc.Process.Signal(syscall.SIGTERM)
	}
}

func (c *Control) stopSupervised() {
	c.mu.Lock()
	c.stop = true
	p := c.proc
	c.mu.Unlock()
	if p == nil {
		return
	}
	p.Process.Signal(syscall.SIGTERM)
	for i := 0; i < 50; i++ {
		c.mu.Lock()
		gone := c.proc == nil
		c.mu.Unlock()
		if gone {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	p.Process.Kill()
}

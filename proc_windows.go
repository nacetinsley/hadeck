package main

import "errors"

func (c *Control) startSupervised() error {
	return errors.New("supervise mode is not available on Windows")
}
func (c *Control) superviseReload() error {
	return errors.New("supervise mode is not available on Windows")
}
func (c *Control) stopSupervised() {}
func (c *Control) superviseStop()  {}

func restartSelf() error { return errors.New("restarting is not available on Windows") }

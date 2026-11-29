package main

import "os"

// openState: no state relay on Windows (herdrPane.state stays empty).
func openState(path string) (*os.File, error) { return os.Open(path) }

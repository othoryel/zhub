//go:build !windows

package main

import "github.com/Diniboy1123/usque/config"

func seal(cfg config.Config) (config.Config, error)   { return cfg, nil }
func unseal(cfg config.Config) (config.Config, error) { return cfg, nil }

package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
)

// ==================== Утилиты ====================

func loadOptionalSecret(value, path string) (string, error) {
	if path == "" {
		return value, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	secret := strings.TrimSpace(string(data))
	if secret == "" {
		return "", fmt.Errorf("пустой файл %s", path)
	}
	return secret, nil
}

func runCmd(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func runCmdSilent(name string, args ...string) string {
	out, _ := exec.Command(name, args...).CombinedOutput()
	return strings.TrimSpace(string(out))
}

func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func isNetTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

// getDefaultInterface определяет внешний интерфейс для MASQUERADE.
// ВАЖНО: использовать "sh", а не "bash" — на OpenWrt (busybox) bash отсутствует,
// из-за чего runCmdSilent возвращал пустую строку и masquerade правил
// молча падало на oifname "" (т.е. не срабатывало). busybox awk/grep/head
// совместимы с этими пайпами.
func getDefaultInterface() string {
	out := runCmdSilent("sh", "-c", "ip route show default | awk '/default/ {print $5}' | head -1")
	if out != "" {
		return strings.TrimSpace(out)
	}
	// Fallback: первый не-loopback интерфейс с IP. На OpenWrt eth0 может
	// быть LAN-портом в мосту (br-lan) без IP — masquerade на него сломается.
	out = runCmdSilent("sh", "-c", "ip -o -4 addr show scope global | awk '{print $2}' | grep -v -E '^lo$|^wg|^tun|^wdtt' | head -1")
	if out != "" {
		return strings.TrimSpace(out)
	}
	return "eth0"
}

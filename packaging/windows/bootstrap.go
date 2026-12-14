package main

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

//go:embed payload.zip
var payload []byte

// Changed at build time for the maintenance executable.
var action = "install"

var kernel = syscall.NewLazyDLL("kernel32.dll")
var system = systemDirectory()
var shell = syscall.NewLazyDLL(filepath.Join(system, "shell32.dll"))
var messageBox = syscall.NewLazyDLL(filepath.Join(system, "user32.dll")).NewProc("MessageBoxW")

func main() {
	if err := run(); err != nil {
		box(fmt.Sprintf("Claudium\n\n%v", err), 0x10)
		os.Exit(1)
	}
}

func run() error {
	if action == "install" && len(os.Args) == 2 && os.Args[1] == "--chromium-provenance" {
		return printChromiumProvenance()
	}

	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if len(os.Args) > 1 {
		return fmt.Errorf("Установщик использует Chromium из пакета Claudium.")
	}
	admin, _, _ := shell.NewProc("IsUserAnAdmin").Call()
	if admin == 0 {
		result, _, _ := shell.NewProc("ShellExecuteW").Call(0, uintptr(unsafe.Pointer(wide("runas"))), uintptr(unsafe.Pointer(wide(exe))), 0, uintptr(unsafe.Pointer(wide(system))), 1)
		if result <= 32 {
			return fmt.Errorf("Windows не запустила установщик с правами администратора. Код %d.", result)
		}
		return nil
	}

	var pf [260]uint16
	result, _, _ := shell.NewProc("SHGetFolderPathW").Call(0, 0x26, 0, 0, uintptr(unsafe.Pointer(&pf[0])))
	if result != 0 {
		return fmt.Errorf("Каталог Program Files недоступен. Код %x.", result)
	}

	stage, err := protectedStage(syscall.UTF16ToString(pf[:]))
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err := extract(stage); err != nil {
		return err
	}

	args := []string{action, exe}
	command := exec.Command(filepath.Join(stage, "Claudium.ProductSetup.exe"), args...)
	command.Dir = stage
	// Use only the bundled runtime and trusted DLL search directories.
	command.Env = setupEnvironment()
	command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("Операция завершилась с ошибкой. %s\n%v", strings.TrimSpace(string(output)), err)
	}
	if action == "uninstall" {
		box("Claudium удалён. Профиль и настройки сохранены.", 0x40)
	} else {
		box("Claudium установлен. Откройте его через меню «Пуск».", 0x40)
	}
	return nil
}

func printChromiumProvenance() error {
	archive, err := zip.NewReader(bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		return err
	}
	entry, err := archive.Open("chromium-provenance.json")
	if err != nil {
		return err
	}
	defer entry.Close()
	_, err = io.Copy(os.Stdout, io.LimitReader(entry, 4096))
	return err
}

func setupEnvironment() []string {
	var env []string
	for _, item := range os.Environ() {
		name, _, _ := strings.Cut(item, "=")
		name = strings.ToUpper(name)
		if strings.HasPrefix(name, "DOTNET_") || strings.HasPrefix(name, "CORECLR_") ||
			strings.HasPrefix(name, "COMPLUS_") || strings.HasPrefix(name, "COR_") || name == "PATH" {
			continue
		}
		env = append(env, item)
	}
	return append(env, "PATH="+system)
}

func protectedStage(parent string) (string, error) {
	attributes, err := syscall.GetFileAttributes(syscall.StringToUTF16Ptr(parent))
	if err != nil {
		return "", err
	}
	if attributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return "", fmt.Errorf("Путь установщика не должен быть ссылкой.")
	}
	// The initial DACL only grants write access to Administrators and SYSTEM.
	var descriptor uintptr
	convert := syscall.NewLazyDLL(filepath.Join(system, "advapi32.dll")).
		NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	ok, _, err := convert.Call(uintptr(unsafe.Pointer(wide("O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)"))), 1,
		uintptr(unsafe.Pointer(&descriptor)), 0)
	if ok == 0 {
		return "", err
	}
	defer kernel.NewProc("LocalFree").Call(descriptor)
	security := syscall.SecurityAttributes{
		Length: uint32(unsafe.Sizeof(syscall.SecurityAttributes{})), SecurityDescriptor: descriptor,
	}
	// Generate a name without creating anything in an unprotected temporary directory.
	stage := filepath.Join(parent, fmt.Sprintf("Claudium.Setup-%d", os.Getpid()))
	if err := syscall.CreateDirectory(syscall.StringToUTF16Ptr(stage), &security); err != nil {
		return "", err
	}
	return stage, nil
}

func extract(folder string) error {
	archive, err := zip.NewReader(bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		return err
	}
	for _, entry := range archive.File {
		if entry.Name != filepath.Base(entry.Name) || strings.ContainsAny(entry.Name, `/:\`) || !entry.Mode().IsRegular() {
			return fmt.Errorf("Недопустимый файл в установочном пакете.")
		}
		if err := extractFile(entry, filepath.Join(folder, entry.Name)); err != nil {
			return err
		}
	}
	return nil
}

func extractFile(entry *zip.File, path string) error {
	source, err := entry.Open()
	if err != nil {
		return err
	}
	defer source.Close()
	target, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(target, source)
	closeErr := target.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func systemDirectory() string {
	var path [260]uint16
	result, _, _ := kernel.NewProc("GetSystemDirectoryW").Call(uintptr(unsafe.Pointer(&path[0])), uintptr(len(path)))
	if result == 0 || result >= uintptr(len(path)) {
		os.Exit(1)
	}
	return syscall.UTF16ToString(path[:])
}

func wide(value string) *uint16 {
	return syscall.StringToUTF16Ptr(value)
}

func box(text string, flags uintptr) {
	messageBox.Call(0, uintptr(unsafe.Pointer(wide(text))), uintptr(unsafe.Pointer(wide("Claudium"))), flags|0x10000)
}

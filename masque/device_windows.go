// Local device credentials are bound to the current Windows user.
package main

import (
	"encoding/base64"
	"encoding/json"
	"github.com/Diniboy1123/usque/config"
	"golang.org/x/sys/windows"
	"unsafe"
)

func protect(data []byte, encrypt bool) ([]byte, error) {
	input := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var output windows.DataBlob
	var err error
	if encrypt {
		err = windows.CryptProtectData(&input, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &output)
	} else {
		err = windows.CryptUnprotectData(&input, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &output)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(output.Data)))
	return append([]byte(nil), unsafe.Slice(output.Data, output.Size)...), nil
}
func seal(cfg config.Config) (config.Config, error) {
	plain, err := json.Marshal(cfg)
	if err != nil {
		return config.Config{}, err
	}
	data, err := protect(plain, true)
	return config.Config{PrivateKey: "dpapi:" + base64.StdEncoding.EncodeToString(data), EndpointV4: cfg.EndpointV4}, err
}
func unseal(cfg config.Config) (config.Config, error) {
	if len(cfg.PrivateKey) < 7 || cfg.PrivateKey[:6] != "dpapi:" {
		return cfg, nil
	}
	data, err := base64.StdEncoding.DecodeString(cfg.PrivateKey[6:])
	if err != nil || len(data) == 0 {
		return config.Config{}, err
	}
	plain, err := protect(data, false)
	if err != nil {
		return config.Config{}, err
	}
	var device config.Config
	err = json.Unmarshal(plain, &device)
	if device.EndpointV4 != cfg.EndpointV4 {
		return config.Config{}, windows.ERROR_INVALID_DATA
	}
	return device, err
}

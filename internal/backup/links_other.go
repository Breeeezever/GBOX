//go:build !windows

package backup

import (
	"errors"
	"os"
	"reflect"
)

func rejectHardlinks(f *os.File) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	value := reflect.ValueOf(info.Sys())
	if value.Kind() == reflect.Pointer {
		value = value.Elem()
	}
	if value.Kind() != reflect.Struct {
		return errors.New("cannot inspect backup input link count")
	}
	links := value.FieldByName("Nlink")
	if !links.IsValid() {
		return errors.New("cannot inspect backup input link count")
	}
	switch links.Kind() {
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if links.Uint() == 1 {
			return nil
		}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if links.Int() == 1 {
			return nil
		}
	}
	return errors.New("backup input hard links are forbidden")
}

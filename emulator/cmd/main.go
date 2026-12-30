// Command emulator serves the emulator of plugin-github-settings.
package main

import (
	"github.com/compliance-framework/ccf-plugin-harness/kit"

	emulator "github.com/compliance-framework/plugin-github-settings/emulator"
)

func main() { kit.Main(emulator.Contract, emulator.Register) }

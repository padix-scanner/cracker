package constants

const AppVersion = "0.2.12"
const AppName = "Padix"

const AppCommandName = "padixcracker"

var AppUserAgent = func() string { h, _ := randomHashHex(8); return "PCRK/" + h }()

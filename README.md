# Padix Cracker

FIrst Scan Hosts and then try to crack them with custom and auto generated credentials!

## How to use

1. build it

```bash
go mod download
make build
```

2. run it

```bash
./bin/padixcracker --target 192.168.1.10
```

## Sample commands

1. discover services and Brute Force with Password Spraying:
```bash
make build && ./bin/padixcracker -l1 https://www.expania.es -m T1110.001
```
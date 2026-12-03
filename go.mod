module golang.zx2c4.com/wireguard

go 1.27.4

require (
	golang.org/x/crypto v0.59.0
	golang.org/x/net v0.63.0
	golang.org/x/sys v0.50.0
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2
	gvisor.dev/gvisor v0.0.0-20261124190646-2bf06df5b1d5
)

require (
	github.com/google/btree v1.1.3 // indirect
	golang.org/x/exp v0.0.0-20261201173642-769317750722 // indirect
	golang.org/x/time v0.16.0 // indirect
)

// go get gvisor.dev/gvisor@go
replace gvisor.dev/gvisor => gvisor.dev/gvisor v0.0.0-20261124190646-2bf06df5b1d5

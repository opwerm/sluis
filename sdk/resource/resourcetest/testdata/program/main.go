// A program that links the test issuer, which must panic before main runs.
package main

import "sluis.id/sdk/resource/resourcetest"

func main() {
	resourcetest.New(resourcetest.Options{}).Close()
}

package main

import "fmt"

//go:noinline
func greeting(name string) string { return "Hello, " + name }

//go:noinline
func identity[T any](value T) T { return value }

type box[T any] struct{ value T }

//go:noinline
func (b *box[T]) get() T { return b.value }

func main() {
	b := box[string]{value: "generics"}
	fmt.Println(greeting("GoReSym"), identity(42), b.get())
}

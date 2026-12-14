package iterator

import "sync/atomic"

type Iterator[T any] struct {
	Items []T
	index atomic.Uint64
}

func (it *Iterator[T]) Next() T {
	return it.Items[it.NextIndex()]
}

// NextIndex advances the round-robin cursor and returns the selected index.
func (it *Iterator[T]) NextIndex() int {
	i := it.index.Add(1) - 1
	n := uint64(len(it.Items))
	if n&(n-1) == 0 {
		return int(i & (n - 1))
	}
	return int(i % n)
}

func (it *Iterator[T]) Peek() T {
	n := len(it.Items)
	i := it.index.Load()
	return it.Items[i%uint64(n)]
}

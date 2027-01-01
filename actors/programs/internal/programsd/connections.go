package programsd

import (
	"net"
	"net/http"
	"net/netip"
	"sync"

	"sluis.id/kits/go/rpc"
)

// The places of the connections on which a call was accepted. A connection takes a place with its first accepted call and holds it
// until it is closed. Before that the limits of the listener hold (tlsConfig).
const (
	// connectionsOfOne is how many places one address has.
	connectionsOfOne = 64
	// connectionsInAll is how many places there are.
	connectionsInAll = 128
)

// connections are the open connections. net/http names the caller of a request by the text of its address and port, and so does
// this.
type connections struct {
	mu     sync.Mutex
	open   map[string]*counted
	placed int
	ofOne  map[netip.Addr]int
}

func newConnections() *connections {
	return &connections{open: map[string]*counted{}, ofOne: map[netip.Addr]int{}}
}

// counted is an open connection.
type counted struct {
	net.Conn
	of    *connections
	name  string
	from  netip.Addr
	place bool // guarded by the lock of connections
}

// NetConn gives the connection under this one: the listener sets options of the socket.
func (o *counted) NetConn() net.Conn { return o.Conn }

// add takes note of a new connection.
func (c *connections) add(conn net.Conn) *counted {
	in := &counted{Conn: conn, of: c, name: conn.RemoteAddr().String()}
	if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		in.from = a.AddrPort().Addr().Unmap()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if o := c.open[in.name]; o != nil { // the caller left it, and its port is in use again
		c.remove(o)
	}
	c.open[in.name] = in
	return in
}

// remove forgets a connection and gives its place back. The caller has the lock.
func (c *connections) remove(o *counted) {
	if c.open[o.name] != o {
		return
	}
	delete(c.open, o.name)
	if !o.place {
		return
	}
	c.placed--
	if c.ofOne[o.from]--; c.ofOne[o.from] == 0 {
		delete(c.ofOne, o.from)
	}
}

// accept gives the connection on which a call was accepted its place, if it has none yet. When there is none for it, the connection
// is closed and over names the limit.
func (c *connections) accept(name string) (over string) {
	c.mu.Lock()
	o := c.open[name]
	switch {
	case o == nil || o.place:
	case c.ofOne[o.from] >= connectionsOfOne:
		over = "source"
	case c.placed >= connectionsInAll:
		over = "all"
	default:
		o.place = true
		c.placed++
		c.ofOne[o.from]++
	}
	if over != "" {
		c.remove(o)
	}
	c.mu.Unlock()
	if over != "" {
		_ = o.Conn.Close()
	}
	return over
}

// placedOnly serves the requests of a connection that has a place, and no others: nothing is done for a call whose answer cannot
// be sent.
func (c *connections) placedOnly(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		o := c.open[r.RemoteAddr]
		ok := o != nil && o.place
		c.mu.Unlock()
		if !ok {
			panic(http.ErrAbortHandler)
		}
		h.ServeHTTP(w, r)
	})
}

// Close gives the place back, however often it is called.
func (o *counted) Close() error {
	o.of.mu.Lock()
	o.of.remove(o)
	o.of.mu.Unlock()
	return o.Conn.Close()
}

// bounded is a listener whose connections are noted, so that an accepted one can be given a place.
type bounded struct {
	net.Listener
	open *connections
}

// Accept gives the next connection.
func (b *bounded) Accept() (net.Conn, error) {
	c, err := b.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return b.open.add(c), nil
}

// full writes that a connection found no place. One key for each limit and not for each address: a caller can have many addresses.
func full(lines *rpc.Limiter, over, remote string) {
	lines.Note("connections/"+over, logLine{"a connection was closed: too many are open", []any{"limit", over, "source", sourceOf(remote)}})
}

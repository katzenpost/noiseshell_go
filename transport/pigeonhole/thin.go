package pigeonhole

import (
	"fmt"

	"github.com/katzenpost/katzenpost/client/config"
	"github.com/katzenpost/katzenpost/client/thin"
	thintransport "github.com/katzenpost/katzenpost/client/thin/transport"
	"github.com/katzenpost/katzenpost/pigeonservice/common"
)

// dialThin connects the Go thin client to kpclientd's unix socket and
// returns the Pigeonhole it provides, with a close function.
func dialThin(socket string) (common.Pigeonhole, func() error, error) {
	cfg := &thin.Config{Dial: &thintransport.DialConfig{Unix: &thintransport.UnixDialConfig{Address: socket}}}
	tc := thin.NewThinClient(cfg, &config.Logging{Disable: true, Level: ThinLogLevel})
	if err := tc.Dial(); err != nil {
		return nil, nil, fmt.Errorf("pigeonhole: kpclientd at %s: %w", socket, err)
	}
	return common.NewThinPigeonhole(tc), tc.Close, nil
}

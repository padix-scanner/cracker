package discovery

import (
	"context"
	"net"
	"padix_cracker/pkg/models"
	"time"
)

type ServiceDiscovery interface {
	Name() models.DiscoveryName
	Type() models.DiscoveryType
	Discover(ctx context.Context, stopCtx context.Context, host string, ip net.IP, timeout time.Duration) ([]models.DiscoveryItem, error)
}

var ServiceDiscoveryRegistry []ServiceDiscovery

func Register(c ServiceDiscovery) {
	ServiceDiscoveryRegistry = append(ServiceDiscoveryRegistry, c)
}

func init() {
	Register(WAFDiscovery{})
	Register(WordPressDiscovery{})
	Register(MysqlDiscovery{})
	Register(DNSDiscovery{})
	Register(FTPDiscovery{})
	Register(RTSPDiscovery{})
	// TODO: others
}

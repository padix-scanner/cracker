package discovery

import (
	"context"
	"net"
	"padix_cracker/pkg/models"
)

type ServiceDiscovery interface {
	Name() models.DiscoveryName
	Type() models.DiscoveryType
	Discover(ctx context.Context, host string, ip net.IP) ([]models.DiscoveryItem, error)
}

var ServiceDiscoveryRegistry []ServiceDiscovery

func Register(c ServiceDiscovery) {
	ServiceDiscoveryRegistry = append(ServiceDiscoveryRegistry, c)
}

func init() {
	Register(WordPressDiscovery{})
	// TODO: others
}

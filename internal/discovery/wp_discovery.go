package discovery

import (
	"context"
	"net"
	"padix_cracker/pkg/models"
)

type WordPressDiscovery struct{}

func (WordPressDiscovery) Name() models.DiscoveryName { return models.WordpressDiscovery }
func (WordPressDiscovery) Type() models.DiscoveryType { return models.DiscoveryWebServiceType }

func (WordPressDiscovery) Discover(ctx context.Context, host string, ip net.IP) ([]models.DiscoveryItem, error) {
	var result []models.DiscoveryItem = []models.DiscoveryItem{}

	return result, nil
}

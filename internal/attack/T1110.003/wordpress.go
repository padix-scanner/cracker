package t1110003

import (
	"context"
	"fmt"
	"net"
	"padix_cracker/internal/lib/credgen"
	"padix_cracker/internal/lib/httpx"
	"padix_cracker/pkg/constants"
	"padix_cracker/pkg/models"
	"strings"
)

type WordpressServiceAttack struct{}

func (WordpressServiceAttack) Name() models.DiscoveryName {
	return models.WordpressDiscovery
}

func (WordpressServiceAttack) Attack(ctx context.Context, discovery models.DiscoveryItem, host string, ip net.IP) ([]models.AttackItem, error) {
	var result []models.AttackItem = []models.AttackItem{}
	// =>generate user,pass
	users, pass, err := generateUserPasswords(discovery, host)
	if err != nil {
		return result, err
	}
	// =>brute force on login page
	fmt.Println("mock brute forcing...", users, pass)
	// TODO:
	return result, nil
}

/***************************************/
func generateUserPasswords(discovery models.DiscoveryItem, host string) (users []string, passwords []string, err error) {
	var passwordsList []string
	// =>get predefined wp users
	var predefinedUsers []string
	if raw, ok := discovery.Evidences[constants.FoundedUsersEvidence].(string); ok && raw != "" {
		for _, u := range strings.Split(raw, ",") {
			u = strings.TrimSpace(u)
			if u != "" {
				predefinedUsers = append(predefinedUsers, u)
			}
		}
	}
	// =>get domains
	domain, err := httpx.ExtractDomain(host)
	if err != nil {
		domain = ""
	}
	fmt.Println("mmmmm",host, domain)
	// =>generate usernames list
	usersList, err := credgen.GenerateUsersList(credgen.UsersGeneratorOptions{
		Typ:             credgen.UsernameOrEmailGenerate,
		PredefinedUsers: predefinedUsers,
		Domain:          domain,
	})
	if err != nil {
		return usersList, passwordsList, fmt.Errorf("wp T1110.003 attack credgen users: ", err)
	}
	// fmt.Println("users:", usersList)
	// =>generate passwords list
	passwordsList, err = credgen.GeneratePasswordsList(credgen.PasswordsGeneratorOptions{
		IncludeCommon:   true,
		IncludeUsername: true,
		Usernames:       usersList,
	})
	if err != nil {
		return usersList, passwordsList, fmt.Errorf("wp T1110.003 attack credgen passwords: ", err)
	}
	// fmt.Println("passwords:", passwordsList)
	return usersList, passwordsList, nil
}

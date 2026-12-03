package credgen

import (
	"fmt"
	"net/mail"
	"strings"
)

func GenerateUsersList(opts UsersGeneratorOptions) ([]string, error) {
	users := make([]string, 0, len(opts.PredefinedUsers))

	seen := make(map[string]struct{})

	add := func(user string) {
		user = strings.TrimSpace(user)
		if user == "" {
			return
		}

		key := strings.ToLower(user)
		if _, exists := seen[key]; exists {
			return
		}

		seen[key] = struct{}{}
		users = append(users, user)
	}

	// Add predefined users first.
	for _, user := range opts.PredefinedUsers {
		add(user)
	}

	switch opts.Typ {
	case UsernameGenerate:
		defaultUsers := getDefaultUsers()

		for _, user := range defaultUsers {
			add(user)
		}
	case EmailGenerate:
		defaultUsers := getDefaultUsers()

		// Generate email candidates.
		if opts.Domain != "" {
			userEmails := generateTargetDomainEmails(opts.Domain, defaultUsers)
			for _, email := range userEmails {
				add(email)
			}
		}
	case UsernameOrEmailGenerate:
		defaultUsers := getDefaultUsers()

		for _, user := range defaultUsers {
			add(user)
		}
		// Generate email candidates.
		if opts.Domain != "" {
			userEmails := generateTargetDomainEmails(opts.Domain, defaultUsers)
			for _, email := range userEmails {
				add(email)
			}
		}

	default:
		return nil, fmt.Errorf("unsupported username generation type: %v", opts.Typ)
	}

	return users, nil
}

func getDefaultUsers() []string {
	defaultUsers := []string{
		"admin",
		"administrator",
		"root",
		"editor",
		"author",
		"moderator",
		"manager",
		"support",
		"webmaster",
		"wordpress",
		"wpadmin",
		"test",
		"user",
		"demo",
		"guest",
	}
	return defaultUsers
}

func generateTargetDomainEmails(domain string, users []string) []string {
	var userEmails []string = []string{}
	emailDomain := strings.TrimPrefix(
		strings.TrimSpace(domain),
		"@",
	)

	for _, user := range users {
		// Do not generate emails from existing email addresses.
		if strings.Contains(user, "@") {
			continue
		}

		email := user + "@" + emailDomain

		if _, err := mail.ParseAddress(email); err == nil {
			userEmails = append(userEmails, email)
		}
	}
	return userEmails
}

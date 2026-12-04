package credgen

import "strings"

func GeneratePasswordsList(opts PasswordsGeneratorOptions) ([]string, error) {
	passwords := make([]string, 0)
	seen := make(map[string]struct{})

	add := func(password string) {
		password = strings.TrimSpace(password)
		if password == "" {
			return
		}

		if _, exists := seen[password]; exists {
			return
		}

		seen[password] = struct{}{}
		passwords = append(passwords, password)
	}

	// Predefined passwords.
	for _, password := range opts.PredefinedPasswords {
		add(password)
	}

	// Common passwords.
	if opts.IncludeCommon {
		commonPasswords := getCommonPasswords()
		for _, password := range commonPasswords {
			add(password)
		}
	}

	// Username-derived candidates.
	if opts.IncludeUsername {
		for _, username := range opts.Usernames {
			username = strings.TrimSpace(username)

			if username == "" {
				continue
			}

			// Do not use email addresses as password candidates.
			if strings.Contains(username, "@") {
				continue
			}

			add(username)
		}
	}

	return passwords, nil

}

func getCommonPasswords() []string {
	commonPasswords := []string{
		"password",
		"Password123",
		"admin",
		"admin123",
		"administrator",
		"123456",
		"12345678",
		"123456789",
		"qwerty",
		"welcome",
		"Welcome123",
		"changeme",
		"letmein",
		"test",
		"guest",
		"adminpass",
		"admindemo",
		"P@ssw0rd",
	}
	return commonPasswords
}

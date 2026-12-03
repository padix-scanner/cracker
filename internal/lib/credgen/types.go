package credgen

type UserGenerateType string

const (
	UsernameGenerate        UserGenerateType = "username"
	EmailGenerate           UserGenerateType = "email"
	UsernameOrEmailGenerate UserGenerateType = "username_email"
)

type UsersGeneratorOptions struct {
	Typ             UserGenerateType
	PredefinedUsers []string
	Domain          string
}

type PasswordsGeneratorOptions struct {
	PredefinedPasswords []string
	IncludeCommon       bool
	IncludeUsername     bool
	Usernames           []string
}

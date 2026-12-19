# go-lib-jwtaccessor(jwtaccessor)

## Description

- go-lib-jwtaccessorはRestAPI側でJWT Tokenの検証と格納されているデータの取り出しを行います。
- 現状ではgin(github.com/gin-gonic/gin)の利用を前提としています。
- `JwtAuthMiddleware()` をhttpのミドルウェアとして利用する事で、受け取ったリクエストから `Authorization: Bearer <token>` に含まれているTokenを取り出し検証した結果を返します。
- `ExtracthToken()` はJWT内に格納されているデータを取り出します。取り出したデータは `map[string]any` 型になりますので、適切なデータに変換して利用します。

## Usage

~~~sh
go get github.com/netsinweb/go-lib-jwtaccessor@v0.1.0
~~~

## Config

- ApiSecret string `json:"ApiSecret"` ex)"api-secret-phrase"

## Example

### ミドルウェア設定

main.go
~~~go
jwtaccessor := jwtaccessor.NewJwtAccessor(appConfig.JwtAccessor)
userctrl := userCtrl.NewController(jwtaccessor)

router := gin.Default()
{
	api := router.Group("/api")
	api.Use(jwtaccessor.JwtAuthMiddleware())
	api.GET("/user", userctrl.CurrentUser)
}
~~~

### データの取り出し

CurrentUser.go
~~~go
type tokenExtractor interface {
	ExtracthToken(c *gin.Context) (map[string]any, error)
}

type ctrl struct {
	tokenext tokenExtractor
}

func NewController(
	t tokenExtractor,
) *ctrl {
	return &ctrl{
		tokenext: t,
	}
}

type UserData struct {
	UserUID   uuid.UUID
	RoleNames []string
}

func (c *ctrl) tokenAnalyze(ctx *gin.Context) (UserData, error) {
	var zero UserData
	claims, err := c.tokenext.ExtracthToken(ctx)
	if err != nil {
		return zero, err
	}

	userUidStr, ok := claims["user_uid"].(string)
	if !ok {
		return zero, errors.New("not get user_uid from claims")
	}
	userUid, err := uuid.Parse(userUidStr)
	if err != nil {
		return zero, fmt.Errorf("uuid error: %w (userUidStr=%s)", err, userUidStr)
	}

	var roleNames []string
	rowRoles, ok := claims["roles"].([]any)
	if !ok {
		return zero, errors.New("not get roles from claims")
	}
	for _, rowRole := range rowRoles {
		roleName, ok := rowRole.(string)
		if !ok {
			return zero, fmt.Errorf("invalid rowRole (roleName=%s)", roleName)
		}
		roleNames = append(roleNames, roleName)
	}

	return UserData{
		UserUID:   userUid,
		RoleNames: roleNames,
	}, nil

func (c *ctrl) CurrentUser(ctx *gin.Context) {

	userdata, err := c.tokenAnalyze(ctx)

	// 以下APIの処理
}
~~~

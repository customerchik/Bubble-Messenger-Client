package auth

import (
	"client/search"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExchangeKeys(t *testing.T) {
	login, name, password, device, err := RegTestUser()
	require.NoError(t, err)

	fmt.Println(login, name, password)

	auth := Auth(login, password, device)
	require.NotContains(t, auth, "$")
	authSplitted := strings.Split(auth, "\n")
	require.Equal(t, authSplitted[1], name)

	key := authSplitted[0]
	searchResult := search.SearchUser(login, password, device, "SearchUser", key, 1)
	require.NotContains(t, searchResult, "$")
}

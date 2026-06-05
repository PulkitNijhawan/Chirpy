package auth

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
)

func TestJWTFlow(t *testing.T) {
	secret := "my-secret-123"
	userID := uuid.New()

	t.Run("Valid Token Flow", func(t *testing.T) {
		token, err := MakeJWT(userID, secret)
		assert.NoError(t, err)
		assert.NotEmpty(t, token)

		returnedID, err := ValidateJWT(token, secret)
		assert.NoError(t, err)
		assert.Equal(t, userID, returnedID)
	})

	t.Run("Wrong Secret", func(t *testing.T) {
		token, err := MakeJWT(userID, secret)
		assert.NoError(t, err)

		_, err = ValidateJWT(token, "wrong-secret-password")
		assert.Error(t, err)
	})
}

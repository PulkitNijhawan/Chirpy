package main

import "strings"

func cleanChirp(chirp string) string {
	forbidden := map[string]struct{}{
		"kerfuffle": {},
		"sharbert":  {},
		"fornax":    {},
	}

	words := strings.Split(chirp, " ")
	for i, word := range words {
		loweredWord := strings.ToLower(word)
		if _, exists := forbidden[loweredWord]; exists {
			words[i] = "****"
		}
	}
	return strings.Join(words, " ")
}

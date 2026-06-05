-- +goose Up
ALTER TABLE users ADD is_chirpy_red BOOLEAN NOT NULL DEFAULT FALSE;

-- +goose Down
ALTER TABLE users DELETE is_chirpy_red;

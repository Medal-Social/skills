#!/bin/sh
# Example only: a backup sealed to a classical age recipient.
pg_dump "postgres://app@db.internal/app?sslmode=disable" | age -r age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq > dump.age

// Package config reads and validates piavpn's settings.
//
// Settings come from environment variables; credentials come only from files
// (Compose secrets), never from the environment, so they cannot leak through
// "docker inspect" or process listings. Load checks everything up front and
// reports every problem at once, each naming the variable and how to fix it.
//
// Secret values are wrapped in the Secret type, which prints as "[redacted]"
// in every format and in logs.
package config

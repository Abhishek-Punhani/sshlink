package main

import _ "embed"

// The licences travel inside the program, so every way to install it has them.
//
//go:embed licenses.txt
var licenses string

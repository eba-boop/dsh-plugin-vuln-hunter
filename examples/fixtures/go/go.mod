module example.com/selftest-fixture

go 1.21

require (
	github.com/gin-gonic/gin v1.9.0
	github.com/google/uuid v1.3.0 // indirect
	github.com/stretchr/testify v1.8.0 // indirect
)

replace github.com/gin-gonic/gin => github.com/example/gin-fork v1.9.1

exclude github.com/example/old v0.1.0

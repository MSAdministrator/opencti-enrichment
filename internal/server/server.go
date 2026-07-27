package server

import (
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/MSAdministrator/opencti-enrichment/internal/client"
	conf "github.com/MSAdministrator/opencti-enrichment/internal/config"
	_logger "github.com/MSAdministrator/opencti-enrichment/internal/logger"
)

var logger = _logger.NewLogger(_logger.Info)

type Server struct {
	Server *http.Server
}

func New(config conf.Configuration, client client.Client) (Server, error) {
	// Create server with timeout
	s := Server{}
	s.Server = &http.Server{
		Addr:    fmt.Sprintf(":%d", config.ListeningPort),
		Handler: s.newRouter(config, client),
		// set timeout due CWE-400 - Potential Slowloris Attack
		ReadHeaderTimeout: config.OpenCTI.Timeout,
	}
	return s, nil
}

func (s *Server) newRouter(config conf.Configuration, client client.Client) *gin.Engine {
	// Set the router as the default one shipped with Gin
	router := gin.Default()
	expectedHost := config.ExpectedHost

	logger.Debug("creating new router")

	// Setup Security Headers
	router.Use(func(c *gin.Context) {
		// Only enforce the host header when an expected host is configured.
		if expectedHost != "" && c.Request.Host != expectedHost {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "Invalid host header"})
			return
		}
		c.Header("X-Frame-Options", "DENY")
		c.Header("Content-Security-Policy", "default-src 'self'; connect-src *; font-src *; script-src-elem * 'unsafe-inline'; img-src * data:; style-src * 'unsafe-inline';")
		c.Header("X-XSS-Protection", "1; mode=block")
		c.Header("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
		c.Header("Referrer-Policy", "strict-origin")
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("Permissions-Policy", "geolocation=(),midi=(),sync-xhr=(),microphone=(),camera=(),magnetometer=(),gyroscope=(),fullscreen=(self),payment=()")
		c.Next()
	})

	// Setup route group for the API
	api := router.Group("/api")
	api.GET("enrichment/:observable", client.Route)
	return router
}

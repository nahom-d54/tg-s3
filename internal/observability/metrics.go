package observability

import (
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics owns the Prometheus registry and instruments used by tg-s3.
type Metrics struct {
	Registry *prometheus.Registry

	HTTPRequests *prometheus.CounterVec
	HTTPDuration *prometheus.HistogramVec

	S3Requests        *prometheus.CounterVec
	S3Errors          *prometheus.CounterVec
	S3BytesIn         prometheus.Counter
	S3BytesOut        prometheus.Counter
	JobRuns           *prometheus.CounterVec
	WorkerJobFailures prometheus.Counter
}

// NewMetrics creates and registers all metrics.
func NewMetrics() *Metrics {
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	m := &Metrics{
		Registry: reg,
		HTTPRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tgs3_http_requests_total",
			Help: "HTTP requests processed by tg-s3, by service, method, and status class.",
		}, []string{"service", "method", "status"}),
		HTTPDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "tgs3_http_request_duration_seconds",
			Help:    "HTTP request duration in seconds.",
			Buckets: prometheus.DefBuckets,
		}, []string{"service", "method", "status"}),
		S3Requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tgs3_s3_requests_total",
			Help: "S3 API requests by method and status class.",
		}, []string{"method", "status"}),
		S3Errors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tgs3_s3_errors_total",
			Help: "S3 API error responses by error code.",
		}, []string{"code"}),
		S3BytesIn: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgs3_s3_request_bytes_total",
			Help: "Total decoded request bytes received by the S3 gateway.",
		}),
		S3BytesOut: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgs3_s3_response_bytes_total",
			Help: "Total response bytes sent by the S3 gateway.",
		}),
		JobRuns: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tgs3_jobs_total",
			Help: "Background jobs executed by job type and result.",
		}, []string{"type", "result"}),
		WorkerJobFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgs3_job_failures_total",
			Help: "Background job execution failures (including retried attempts).",
		}),
	}
	reg.MustRegister(m.HTTPRequests, m.HTTPDuration, m.S3Requests, m.S3Errors, m.S3BytesIn, m.S3BytesOut, m.JobRuns, m.WorkerJobFailures)
	return m
}

// Handler returns the Prometheus scrape handler.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
		r.ResponseWriter.WriteHeader(code)
	}
}

func (r *statusRecorder) Write(p []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(p)
}

func statusClass(code int) string {
	if code <= 0 {
		return "unknown"
	}
	return strconv.Itoa(code/100) + "xx"
}

// Instrument wraps an HTTP handler with request count and duration metrics.
func (m *Metrics) Instrument(service string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		status := statusClass(rec.status)
		m.HTTPRequests.WithLabelValues(service, r.Method, status).Inc()
		m.HTTPDuration.WithLabelValues(service, r.Method, status).Observe(time.Since(start).Seconds())
	})
}

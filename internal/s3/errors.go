package s3

import (
	"context"
	"errors"
	"net/http"

	"github.com/nahom-d54/tg-s3/internal/s3/sigv4"
	"github.com/nahom-d54/tg-s3/internal/storage/core"
)

type s3Error struct {
	Status  int
	Code    string
	Message string
}

func (e *s3Error) Error() string { return e.Code + ": " + e.Message }

func errNoSuchBucket() *s3Error {
	return &s3Error{Status: http.StatusNotFound, Code: "NoSuchBucket", Message: "The specified bucket does not exist."}
}
func errNoSuchKey() *s3Error {
	return &s3Error{Status: http.StatusNotFound, Code: "NoSuchKey", Message: "The specified key does not exist."}
}
func errAccessDeniedS3() *s3Error {
	return &s3Error{Status: http.StatusForbidden, Code: "AccessDenied", Message: "Access Denied"}
}
func errInvalidArgument(msg string) *s3Error {
	if msg == "" {
		msg = "Invalid Argument"
	}
	return &s3Error{Status: http.StatusBadRequest, Code: "InvalidArgument", Message: msg}
}
func errMalformedXML() *s3Error {
	return &s3Error{Status: http.StatusBadRequest, Code: "MalformedXML", Message: "The XML you provided was not well-formed or did not validate against our published schema."}
}
func errNotImplemented() *s3Error {
	return &s3Error{Status: http.StatusNotImplemented, Code: "NotImplemented", Message: "A header you provided implies functionality that is not implemented."}
}
func errMethodNotAllowed() *s3Error {
	return &s3Error{Status: http.StatusMethodNotAllowed, Code: "MethodNotAllowed", Message: "The specified method is not allowed against this resource."}
}
func errInternal() *s3Error {
	return &s3Error{Status: http.StatusInternalServerError, Code: "InternalError", Message: "We encountered an internal error. Please try again."}
}
func errSignatureMismatch() *s3Error {
	return &s3Error{Status: http.StatusForbidden, Code: "SignatureDoesNotMatch", Message: "The request signature we calculated does not match the signature you provided. Check your AWS secret access key and signing method."}
}

// mapError converts core/auth/sigv4 errors into S3 error responses.
func (s *Server) mapError(err error) *s3Error {
	if err == nil {
		return nil
	}
	if e, ok := err.(*s3Error); ok {
		return e
	}
	var se *sigv4.Error
	if errors.As(err, &se) {
		return &s3Error{Status: se.Status, Code: se.Code, Message: se.Message}
	}
	if ae, ok := sigv4.AsError(err); ok {
		return &s3Error{Status: ae.Status, Code: ae.Code, Message: ae.Message}
	}
	var bEE *core.BucketExistsError
	if errors.As(err, &bEE) {
		if bEE.OwnedByYou {
			return &s3Error{Status: http.StatusConflict, Code: "BucketAlreadyOwnedByYou", Message: "Your previous request to create the named bucket succeeded and you already own it."}
		}
		return &s3Error{Status: http.StatusConflict, Code: "BucketAlreadyExists", Message: "The requested bucket name is not available. The bucket namespace is shared by all users of the system. Please select a different name and try again."}
	}
	var tooSmall *core.EntityTooSmallError
	if errors.As(err, &tooSmall) {
		return &s3Error{Status: http.StatusBadRequest, Code: "EntityTooSmall", Message: tooSmall.Error()}
	}
	var invalidPart *core.InvalidPartError
	if errors.As(err, &invalidPart) {
		return &s3Error{Status: http.StatusBadRequest, Code: "InvalidPart", Message: invalidPart.Error()}
	}
	switch {
	case errors.Is(err, core.ErrBucketNotFound):
		return errNoSuchBucket()
	case errors.Is(err, core.ErrObjectNotFound):
		return errNoSuchKey()
	case errors.Is(err, core.ErrBucketNotEmpty):
		return &s3Error{Status: http.StatusConflict, Code: "BucketNotEmpty", Message: "The bucket you tried to delete is not empty."}
	case errors.Is(err, core.ErrNoSuchUpload):
		return &s3Error{Status: http.StatusNotFound, Code: "NoSuchUpload", Message: "The specified multipart upload does not exist. The upload ID might be invalid, or the multipart upload might have been aborted or completed."}
	case errors.Is(err, core.ErrEntityTooLarge):
		return &s3Error{Status: http.StatusBadRequest, Code: "EntityTooLarge", Message: "Your proposed upload exceeds the maximum allowed object size."}
	case errors.Is(err, core.ErrEntityTooSmall):
		return &s3Error{Status: http.StatusBadRequest, Code: "EntityTooSmall", Message: "Your proposed upload is smaller than the minimum allowed object size."}
	case errors.Is(err, core.ErrBadDigest):
		return &s3Error{Status: http.StatusBadRequest, Code: "BadDigest", Message: "The Content-MD5 you specified did not match what we received."}
	case errors.Is(err, core.ErrIncompleteBody):
		return &s3Error{Status: http.StatusBadRequest, Code: "IncompleteBody", Message: "You did not provide the number of bytes specified by the Content-Length HTTP header."}
	case errors.Is(err, core.ErrPreconditionFailed):
		return &s3Error{Status: http.StatusPreconditionFailed, Code: "PreconditionFailed", Message: "At least one of the pre-conditions you specified did not hold."}
	case errors.Is(err, core.ErrUploadsPaused):
		return &s3Error{Status: http.StatusServiceUnavailable, Code: "ServiceUnavailable", Message: "New uploads are temporarily paused by the service administrator."}
	case errors.Is(err, core.ErrStagingFull):
		return &s3Error{Status: http.StatusServiceUnavailable, Code: "SlowDown", Message: "Temporary staging capacity is exhausted. Please retry later."}
	case errors.Is(err, core.ErrInvalidPart):
		return &s3Error{Status: http.StatusBadRequest, Code: "InvalidPart", Message: err.Error()}
	case errors.Is(err, core.ErrInvalidArgument):
		return errInvalidArgument(err.Error())
	case errors.Is(err, core.ErrInvalidContinuation):
		return &s3Error{Status: http.StatusBadRequest, Code: "InvalidArgument", Message: "The continuation token provided is incorrect."}
	case errors.Is(err, core.ErrChunkCorrupt), errors.Is(err, core.ErrEncryptionKeyMissing):
		if s.Logger != nil {
			s.Logger.Error("object integrity/encryption error", "error", err.Error())
		}
		return errInternal()
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return &s3Error{Status: http.StatusInternalServerError, Code: "RequestTimeout", Message: "Your socket connection to the server was not read from or written to within the timeout period."}
	}
	if s.Logger != nil {
		s.Logger.Error("unhandled s3 error", "error", err.Error())
	}
	return errInternal()
}

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, err *s3Error, head bool) {
	if err == nil {
		err = errInternal()
	}
	if err.Status >= 500 && s.Logger != nil {
		s.Logger.Error("s3 request failed", "code", err.Code, "status", err.Status, "resource", r.URL.Path, "request_id", requestIDFromContext(r.Context()))
	}
	if s.Metrics != nil {
		s.Metrics.S3Errors.WithLabelValues(err.Code).Inc()
	}
	w.Header().Set("Content-Type", "application/xml")
	if head {
		w.WriteHeader(err.Status)
		return
	}
	reqID := requestIDFromContext(r.Context())
	body := ErrorResponse{
		Code:      err.Code,
		Message:   err.Message,
		Resource:  r.URL.Path,
		RequestID: reqID,
		HostID:    hostIDFor(reqID),
	}
	raw, mErr := xmlMarshal(body)
	if mErr != nil {
		w.WriteHeader(err.Status)
		return
	}
	w.WriteHeader(err.Status)
	_, _ = w.Write([]byte(xmlHeader))
	_, _ = w.Write(raw)
}

package restconftest

import (
	"encoding/json"
	"encoding/xml"
)

// Error represents one RFC 8040 §7.1 error entry inside an
// ietf-restconf:errors response body.
type Error struct {
	// Status is the HTTP status sent when an [OperationFunc] returns the error.
	// Zero means 500. It is not part of the response body, and
	// [Exchange.RespondError] ignores it.
	Status int `json:"-" xml:"-"`

	ErrorType    string `json:"error-type" xml:"error-type"`
	ErrorTag     string `json:"error-tag" xml:"error-tag"`
	ErrorAppTag  string `json:"error-app-tag,omitempty" xml:"error-app-tag,omitempty"`
	ErrorPath    string `json:"error-path,omitempty" xml:"error-path,omitempty"`
	ErrorMessage string `json:"error-message,omitempty" xml:"error-message,omitempty"`
}

// Error implements the error interface.
func (e *Error) Error() string {
	msg := "restconftest: " + e.ErrorType + " error " + e.ErrorTag
	if e.ErrorMessage != "" {
		msg += ": " + e.ErrorMessage
	}
	return msg
}

type jsonErrorEnvelope struct {
	Errors struct {
		Error []Error `json:"error"`
	} `json:"ietf-restconf:errors"`
}

type xmlErrorEnvelope struct {
	XMLName xml.Name `xml:"urn:ietf:params:xml:ns:yang:ietf-restconf errors"`
	Error   []Error  `xml:"error"`
}

func marshalErrors(format wireFormat, errs ...Error) []byte {
	if format == formatXML {
		env := xmlErrorEnvelope{Error: errs}
		b, _ := xml.Marshal(env)
		return b
	}
	var env jsonErrorEnvelope
	env.Errors.Error = errs
	b, _ := json.Marshal(env)
	return b
}

func protocolError(tag, msg string) Error {
	return Error{
		ErrorType:    "protocol",
		ErrorTag:     tag,
		ErrorMessage: msg,
	}
}

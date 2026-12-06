package discovery

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/textproto"
	C "padix_cracker/pkg/constants"
	"padix_cracker/pkg/models"
	"strconv"
	"strings"
	"time"
)

type RTSPDiscovery struct{}

func (RTSPDiscovery) Name() models.DiscoveryName {
	return models.RTSPDiscovery
}

func (RTSPDiscovery) Type() models.DiscoveryType {
	return models.DiscoveryProtocolType
}

var commonRTSPPorts = []int{
	554,
	8554,
	10554,
}

func (RTSPDiscovery) Discover(
	ctx context.Context,
	host string,
	ip net.IP,
	timeout time.Duration,
) ([]models.DiscoveryItem, error) {
	result := make([]models.DiscoveryItem, 0)

	// if timeout <= 0 {
	timeout = 5 * time.Second
	// }

	target := host
	if ip != nil {
		target = ip.String()
	}

	for _, port := range commonRTSPPorts {
		if err := ctx.Err(); err != nil {
			return result, err
		}

		address := net.JoinHostPort(target, strconv.Itoa(port))

		conn, err := (&net.Dialer{
			Timeout: timeout,
		}).DialContext(ctx, "tcp", address)

		if err != nil {
			continue
		}

		item, detected := probeRTSP(conn, port, timeout)
		conn.Close()

		if detected {
			result = append(result, item)
			break
		}
	}

	return result, nil
}

func probeRTSP(
	conn net.Conn,
	port int,
	timeout time.Duration,
) (models.DiscoveryItem, bool) {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return models.DiscoveryItem{}, false
	}

	evidences := make(map[C.EvidenceType]any)

	optionsResponse, err := sendRTSPRequest(
		conn,
		"OPTIONS",
		"*",
		1,
	)
	if err != nil {
		return models.DiscoveryItem{}, false
	}

	if optionsResponse.StatusCode < 100 ||
		optionsResponse.StatusCode >= 400 {
		return models.DiscoveryItem{}, false
	}

	evidences["rtsp_options_status"] = optionsResponse.StatusCode

	if optionsResponse.Server != "" {
		evidences["server"] = optionsResponse.Server
	}

	if optionsResponse.Public != "" {
		evidences["supported_methods"] = optionsResponse.Public
	}

	confidence := "High"

	// Try to identify an actual RTSP media endpoint.
	describeResponse, err := sendRTSPRequest(
		conn,
		"DESCRIBE",
		"rtsp://"+net.JoinHostPort(conn.RemoteAddr().String(), strconv.Itoa(port))+"/",
		2,
	)

	if err == nil {
		evidences["rtsp_describe_status"] = describeResponse.StatusCode

		if describeResponse.ContentType != "" {
			evidences["content_type"] = describeResponse.ContentType
		}

		if describeResponse.StatusCode == 200 {
			confidence = "High"

			if describeResponse.Body != "" {
				evidences["sdp"] = describeResponse.Body
			}
		}
	} else {
		confidence = "Medium"
	}

	product := "RTSP Server"

	if optionsResponse.Server != "" {
		product = optionsResponse.Server
	}

	return models.DiscoveryItem{
		Type:       models.DiscoveryProtocolType,
		Name:       models.RTSPDiscovery,
		Port:       strconv.Itoa(port),
		Protocol:   "TCP",
		Product:    product,
		State:      "open",
		Confidence: confidence,
		Evidences:  evidences,
	}, true
}

type rtspResponse struct {
	StatusCode  int
	Status      string
	Server      string
	Public      string
	ContentType string
	Body        string
}

func sendRTSPRequest(
	conn net.Conn,
	method string,
	uri string,
	cseq int,
) (*rtspResponse, error) {
	request := fmt.Sprintf(
		"%s %s RTSP/1.0\r\nCSeq: %d\r\nUser-Agent: PADIX-Scanner/1.0\r\nAccept: application/sdp\r\n\r\n",
		method,
		uri,
		cseq,
	)

	if _, err := conn.Write([]byte(request)); err != nil {
		return nil, err
	}

	reader := bufio.NewReader(conn)
	tp := textproto.NewReader(reader)

	statusLine, err := tp.ReadLine()
	if err != nil {
		return nil, err
	}

	parts := strings.SplitN(statusLine, " ", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "RTSP/") {
		return nil, fmt.Errorf("invalid RTSP response")
	}

	statusCode, err := strconv.Atoi(parts[1])
	if err != nil {
		return nil, err
	}

	headers, err := tp.ReadMIMEHeader()
	if err != nil {
		return nil, err
	}

	response := &rtspResponse{
		StatusCode:  statusCode,
		Status:      statusLine,
		Server:      headers.Get("Server"),
		Public:      headers.Get("Public"),
		ContentType: headers.Get("Content-Type"),
	}

	if length := headers.Get("Content-Length"); length != "" {
		n, err := strconv.Atoi(length)
		if err == nil && n > 0 && n <= 1024*1024 {
			body := make([]byte, n)
			if _, err := reader.Read(body); err == nil {
				response.Body = string(body)
			}
		}
	}

	return response, nil
}

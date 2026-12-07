package discovery

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/textproto"
	useragent "padix_cracker/internal/lib/user_agent"
	C "padix_cracker/pkg/constants"
	"padix_cracker/pkg/models"
	"slices"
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

func (r RTSPDiscovery) Discover(
	ctx context.Context,
	stopCtx context.Context,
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
	var targetPort int
	var targetProto string
	var targetConn net.Conn
	for _, p := range commonRTSPPorts {
		if err := ctx.Err(); err != nil {
			return result, err
		}

		address := net.JoinHostPort(target, strconv.Itoa(p.port))
		var founded = false

		if p.proto == 1 || p.proto == 3 {
			conn, err := (&net.Dialer{
				Timeout: timeout,
			}).DialContext(ctx, "tcp", address)
			// fmt.Println("aaaa",target, err, port)
			if err == nil {
				founded = true
				targetProto = "tcp"
				targetConn = conn
			}
		}
		if !founded && (p.proto == 2 || p.proto == 3) {
			conn, err := (&net.Dialer{
				Timeout: timeout,
			}).DialContext(ctx, "udp", address)
			// fmt.Println("aaaa",target, err, port)
			if err == nil {
				// =>test has valid response
				conn.SetDeadline(time.Now().Add(timeout))

				response, probeErr := sendRTSPRequest(
					conn,
					"udp",
					"OPTIONS",
					"*",
					1,
				)

				if probeErr == nil &&
					response.StatusCode >= 100 &&
					response.StatusCode < 400 {

					founded = true
					targetProto = "udp"
					targetConn = conn
				} else {
					conn.Close()
				}
			}
		}

		if !founded {
			continue
		}
		targetPort = p.port
		break

	}
	if targetPort > 0 {
		// fmt.Printf("rtsp detected on %s:%d %s protocol...\n", ip, targetPort, targetProto)
		item, detected := r.probeRTSP(targetConn, targetPort, targetProto, timeout)
		targetConn.Close()

		if detected {
			result = append(result, item)
		}

	}

	return result, nil
}

func (r RTSPDiscovery) probeRTSP(
	conn net.Conn,
	port int,
	proto string,
	timeout time.Duration,
) (models.DiscoveryItem, bool) {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return models.DiscoveryItem{}, false
	}

	evidences := make(map[C.EvidenceType]any)

	optionsResponse, err := sendRTSPRequest(
		conn,
		proto,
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

	if optionsResponse.Public != "" {
		evidences[C.RTSPSupportedMethodsEvidence] = optionsResponse.Public
	}

	confidence := "High"
	product := "RTSP Server"
	rtsp_endpoints, err := r.findRTSPEndpoints(conn,
		port, proto, timeout)
	if err != nil || len(rtsp_endpoints) == 0 {
		confidence = "Medium"
	}
	if err == nil {
		evidences[C.RTSPTotalEndpointsFoundEvidence] = len(rtsp_endpoints)
		var openEndpoints []string = []string{}
		var needAuthEndpoints []string = []string{}
		var encodingsFounded []string = []string{}
		for _, endpoint := range rtsp_endpoints {
			if endpoint.server != "" {
				product = endpoint.server
			}
			if endpoint.encoding != "" && !slices.Contains(encodingsFounded, endpoint.encoding) {
				encodingsFounded = append(encodingsFounded, endpoint.encoding)

			}

			if endpoint.frameRate > 0 {
				evidences[C.RTSPFrameRateEvidence] = endpoint.frameRate
			}
			if endpoint.camera.Confidence != "low" {
				if endpoint.camera.Firmware != "" {
					evidences[C.RTSPFirmwareEvidence] = endpoint.camera.Firmware
				}
				if endpoint.camera.Model != "" {
					evidences[C.RTSPModelEvidence] = endpoint.camera.Model
				}
				if endpoint.camera.Vendor != "" {
					evidences[C.RTSPVendorEvidence] = endpoint.camera.Vendor
				}

			}

			switch endpoint.status {
			case 200, 201, 202:
				openEndpoints = append(openEndpoints, endpoint.path)

			case 401, 403:
				needAuthEndpoints = append(needAuthEndpoints, endpoint.path)
			}
		}
		if len(encodingsFounded) > 0 {
			evidences[C.RTSPEncodingsEvidence] = strings.Join(encodingsFounded, ",")
		}
		if len(openEndpoints) > 0 {
			evidences[C.RTSPOpenEndpointsEvidence] = strings.Join(openEndpoints, ",")
		}
		if len(needAuthEndpoints) > 0 {
			evidences[C.RTSPNeedAuthEndpointsEvidence] = strings.Join(needAuthEndpoints, ",")
		}
	}

	return models.DiscoveryItem{
		Type:       models.DiscoveryProtocolType,
		Name:       models.RTSPDiscovery,
		Port:       strconv.Itoa(port),
		Protocol:   strings.ToUpper(proto),
		Product:    product,
		State:      "open",
		Confidence: confidence,
		Evidences:  evidences,
	}, true
}

func (r RTSPDiscovery) findRTSPEndpoints(
	conn net.Conn,
	port int,
	proto string,
	timeout time.Duration,
) ([]rtspEndpoint, error) {
	endpoints := make([]rtspEndpoint, 0)

	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return endpoints, err
	}

	baseURL := "rtsp://" + net.JoinHostPort(host, strconv.Itoa(port))

	cseq := 2

	// Avoid spending the entire scan timeout on one endpoint.
	requestTimeout := 750 * time.Millisecond
	if timeout > 0 && timeout < requestTimeout {
		requestTimeout = timeout
	}

	for _, path := range commonRTSPPaths {
		uri := baseURL + path

		if err := conn.SetDeadline(time.Now().Add(requestTimeout)); err != nil {
			return endpoints, err
		}

		response, err := sendRTSPRequest(
			conn,
			proto,
			"DESCRIBE",
			uri,
			cseq,
		)
		cseq++

		if err != nil {
			// A timeout or connection failure makes further requests
			// on this connection unreliable.
			break
		}
		fmt.Println(path, response)
		switch response.StatusCode {
		case 200, 401, 403:
			endpoints = append(endpoints, rtspEndpoint{
				path:      path,
				status:    response.StatusCode,
				server:    response.Server,
				frameRate: response.FrameRate,
				encoding:  response.Encoding,
				camera:    response.Camera,
			})
		}
	}

	return endpoints, nil
}

func sendRTSPRequest(
	conn net.Conn,
	proto string,
	method string,
	uri string,
	cseq int,
) (*rtspResponse, error) {

	request := fmt.Sprintf(
		"%s %s RTSP/1.0\r\nCSeq: %d\r\nUser-Agent: %s\r\nAccept: application/sdp\r\n\r\n",
		method,
		uri,
		cseq,
		useragent.RandomUserAgent(),
	)

	if _, err := conn.Write([]byte(request)); err != nil {
		return nil, err
	}

	var reader *bufio.Reader

	if proto == "udp" {
		buffer := make([]byte, 65535)

		n, err := conn.Read(buffer)
		if err != nil {
			return nil, err
		}

		reader = bufio.NewReader(bytes.NewReader(buffer[:n]))
	} else {
		reader = bufio.NewReader(conn)
	}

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
			if _, err := io.ReadFull(reader, body); err == nil {
				response.Body = string(body)
			}
		}
	}

	if response.Body != "" &&
		strings.Contains(response.ContentType, "application/sdp") {

		response.FrameRate, response.Encoding =
			parseRTSPMediaInfo(response.Body)

		response.Camera = detectCameraInfo(response.Body)
	}

	return response, nil
}
func parseRTSPMediaInfo(sdp string) (float64, string) {
	var (
		frameRate float64
		encoding  string
		inVideo   bool
	)

	scanner := bufio.NewScanner(strings.NewReader(sdp))

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		if strings.HasPrefix(line, "m=") {
			inVideo = strings.HasPrefix(line, "m=video ")
			continue
		}

		if !inVideo {
			continue
		}

		if strings.HasPrefix(line, "a=framerate:") {
			value := strings.TrimPrefix(line, "a=framerate:")
			frameRate, _ = strconv.ParseFloat(
				strings.TrimSpace(value), 64,
			)
		}

		if strings.HasPrefix(line, "a=rtpmap:") {
			parts := strings.Fields(
				strings.TrimPrefix(line, "a=rtpmap:"),
			)

			if len(parts) >= 2 {
				codec := strings.Split(parts[1], "/")
				if len(codec) > 0 {
					encoding = codec[0]
				}
			}
			// fmt.Println("ssss",encoding, parts)
		}
	}

	return frameRate, encoding
}

// DetectCameraInfo inspects a raw RTSP response (or concatenated set of
// DESCRIBE responses) and returns best-effort vendor/firmware identification.
func detectCameraInfo(response string) CameraInfo {
	info := CameraInfo{
		Vendor:     "",
		Model:      "",
		Firmware:   "",
		Confidence: "low",
	}

	bestWeight := -1
	for _, sig := range signals {
		m := sig.pattern.FindString(response)
		if m == "" {
			continue
		}
		if sig.weight > bestWeight {
			bestWeight = sig.weight
			info.Vendor = sig.vendor
			info.Model = sig.model
			info.MatchedOn = fmt.Sprintf("%s (%q)", sig.label, strings.TrimSpace(m))
		}
	}

	// Confidence banding from the winning signal's weight
	switch {
	case bestWeight >= 85:
		info.Confidence = "high"
	case bestWeight >= 50:
		info.Confidence = "medium"
	case bestWeight >= 0:
		info.Confidence = "low"
	}

	// Explicit firmware/version extraction (independent of vendor match;
	// bumps confidence to high if a vendor was already identified)
	for _, re := range firmwarePatterns {
		if m := re.FindStringSubmatch(response); len(m) > 1 {
			info.Firmware = m[1]
			if info.Vendor != "" {
				info.Confidence = "high"
			}
			break
		}
	}

	// Model extraction fallback if no signature already supplied one
	if info.Model == "" {
		for _, re := range modelPatterns {
			if m := re.FindStringSubmatch(response); len(m) > 1 {
				info.Model = m[1]
				break
			}
		}
	}

	// Last-resort weak model hint: H264 profile-level-id, only used if we
	// still have nothing better (doesn't affect confidence — it's not
	// vendor-specific on its own).
	if info.Model == "" {
		if m := profileLevelPattern.FindStringSubmatch(response); len(m) > 1 {
			info.Model = "profile-level-id:" + m[1]
		}
	}

	return info
}

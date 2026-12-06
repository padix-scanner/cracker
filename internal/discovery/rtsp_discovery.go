package discovery

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/textproto"
	useragent "padix_cracker/internal/lib/user_agent"
	C "padix_cracker/pkg/constants"
	"padix_cracker/pkg/models"
	"strconv"
	"strings"
	"time"
)

type rtspEndpoint struct {
	path   string
	status int
	server string
}
type rtspResponse struct {
	StatusCode  int
	Status      string
	Server      string
	Public      string
	ContentType string
	Body        string
}
type RTSPDiscovery struct{}

func (RTSPDiscovery) Name() models.DiscoveryName {
	return models.RTSPDiscovery
}

func (RTSPDiscovery) Type() models.DiscoveryType {
	return models.DiscoveryProtocolType
}

var commonRTSPPorts = []int{
	554,  //56.06%
	555,  //2.52%
	8554, //1.32%
	556,  //1.27%
	5445, //0.79%
	5554, //0.73%
}

var commonRTSPPaths = []string{
	// Generic
	"/",
	"/live",
	"/stream",
	"/stream1",
	"/stream2",
	"/live.sdp",
	"/live1.sdp",
	"/live2.sdp",

	// Hikvision
	"/Streaming/Channels/101",
	"/Streaming/Channels/102",
	"/h264/ch1/main/av_stream",
	"/h264/ch1/sub/av_stream",

	// Dahua / Amcrest
	"/cam/realmonitor?channel=1&subtype=0",
	"/cam/realmonitor?channel=1&subtype=1",

	// Xiongmai / XMeye
	"/user=admin&password=&channel=1&stream=0.sdp?real_stream",
	"/user=admin&password=&channel=1&stream=1.sdp?real_stream",

	// Uniview
	"/unicast/c1/s0/live",
	"/unicast/c1/s1/live",
	"/media/video1",
	"/media/video2",

	// Axis
	"/axis-media/media.amp",

	// Hanwha / Samsung
	"/profile2/media.smp",
	"/profile3/media.smp",

	// Reolink
	"/h264Preview_01_main",
	"/h264Preview_01_sub",
	"/h265Preview_01_main",
	"/Preview_01_main",

	// TP-Link
	"/stream1",
	"/stream2",

	// Foscam
	"/videoMain",
	"/videoSub",

	// Bosch
	"/?inst=1",
	"/?inst=2",
	"/rtsp_tunnel",

	// TVT
	"/chID=1&streamType=main&linkType=tcp",
	"/chID=1&streamType=sub&linkType=tcp",

	// Lorex / Swann
	"/ch01/0",
	"/ch01/1",

	// Avigilon
	"/defaultPrimary?streamType=u",
	"/defaultSecondary?streamType=u",

	// Panasonic / i-PRO
	"/MediaInput/h264/stream_1",
	"/MediaInput/h264/stream_2",

	// Sony
	"/media/video1",
	"/media/video2",

	// Mobotix
	"/mobotix.h264",
	"/stream0/mobotix.mjpeg",

	// Grandstream
	"/0",
	"/4",

	// Milesight
	"/main",
	"/sub",

	// D-Link
	"/live1.sdp",
	"/live2.sdp",

	// Eufy / Wyze
	"/live0",
}

func (r RTSPDiscovery) Discover(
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

		item, detected := r.probeRTSP(conn, port, timeout)
		conn.Close()

		if detected {
			result = append(result, item)
			break
		}
	}

	return result, nil
}

func (r RTSPDiscovery) probeRTSP(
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

	if optionsResponse.Server != "" {
		evidences["server"] = optionsResponse.Server
	}

	if optionsResponse.Public != "" {
		evidences[C.RTSPSupportedMethodsEvidence] = optionsResponse.Public
	}

	confidence := "High"
	product := "RTSP Server"
	rtsp_endpoints, err := r.findRTSPEndpoints(conn,
		port, timeout)
	if err != nil || len(rtsp_endpoints) == 0 {
		confidence = "Medium"
	}
	if err == nil {
		evidences[C.RTSPTotalEndpointsFoundEvidence] = len(rtsp_endpoints)
		var openEndpoints []string = []string{}
		var needAuthEndpoints []string = []string{}
		for _, endpoint := range rtsp_endpoints {
			if endpoint.server != "" {
				product = endpoint.server
			}

			switch endpoint.status {
			case 200, 201, 202:
				openEndpoints = append(openEndpoints, endpoint.path)

			case 401, 403:
				needAuthEndpoints = append(needAuthEndpoints, endpoint.path)
			}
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
		Protocol:   "TCP",
		Product:    product,
		State:      "open",
		Confidence: confidence,
		Evidences:  evidences,
	}, true
}

func (r RTSPDiscovery) findRTSPEndpoints(
	conn net.Conn,
	port int,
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
		// fmt.Println(response)
		switch response.StatusCode {
		case 200, 401, 403:
			endpoints = append(endpoints, rtspEndpoint{
				path:   path,
				status: response.StatusCode,
				server: response.Server,
			})
		}
	}

	return endpoints, nil
}

func sendRTSPRequest(
	conn net.Conn,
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
			if _, err := io.ReadFull(reader, body); err == nil {
				response.Body = string(body)
			}
		}
	}

	return response, nil
}

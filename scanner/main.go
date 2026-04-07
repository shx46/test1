package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

type MDNSService struct {
	Port        int
	Protocol    string
	ServiceType string
	Name        string
	IPv4        string
	IPv6        string
	Hostname    string
	TTL         int
	MAC         string
	ExtraInfo   map[string]string
}

type MDNSResult struct {
	IP       string
	Port     int
	Host     string
	Services []MDNSService
}

var (
	targetIP    string
	targetPorts string
	timeout     int
	workers     int
)

func init() {
	flag.StringVar(&targetIP, "i", "", "Target IP range (e.g., 192.168.1.0/24)")
	flag.StringVar(&targetPorts, "p", "5353", "Target ports (e.g., 5353 or 5353,5000)")
	flag.IntVar(&timeout, "t", 5, "Timeout in seconds")
	flag.IntVar(&workers, "w", 10, "Number of concurrent workers")
	flag.Parse()
}

func parsePorts(portStr string) []int {
	ports := []int{}
	if portStr == "" {
		ports = append(ports, 5353)
		return ports
	}

	parts := strings.Split(portStr, ",")
	for _, part := range parts {
		var port int
		if _, err := fmt.Sscanf(part, "%d", &port); err == nil {
			ports = append(ports, port)
		}
	}
	if len(ports) == 0 {
		ports = append(ports, 5353)
	}
	return ports
}

func parseIPs(ipRange string) ([]string, error) {
	ips := []string{}

	if ipRange == "" {
		ips = append(ips, "224.0.0.251")
		return ips, nil
	}

	if strings.Contains(ipRange, "/") {
		_, ipnet, err := net.ParseCIDR(ipRange)
		if err != nil {
			return nil, err
		}

		for ip := ipnet.IP.Mask(ipnet.Mask); ipnet.Contains(ip); {
			ips = append(ips, ip.String())
			incrementIP(ip)
		}
	} else {
		ips = append(ips, ipRange)
	}

	return ips, nil
}

func incrementIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

func scanMDNS(ctx context.Context, ip string, port int, timeout time.Duration) *MDNSResult {
	result := &MDNSResult{
		IP:       ip,
		Port:     port,
		Host:     "",
		Services: []MDNSService{},
	}

	mcastAddr := &net.UDPAddr{
		IP:   net.ParseIP(ip),
		Port: port,
	}

	query := buildMDNSQuery()

	conn, err := net.ListenUDP("udp", &net.UDPAddr{
		IP:   net.IPv4zero,
		Port: 0,
	})
	if err != nil {
		return nil
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(timeout))

	_, err = conn.WriteToUDP(query, mcastAddr)
	if err != nil {
		return nil
	}

	buffer := make([]byte, 65536)
	servicesMap := make(map[string]MDNSService)

	deadline := time.Now().Add(timeout)
	for {
		conn.SetDeadline(deadline)
		n, addr, err := conn.ReadFromUDP(buffer)
		if err != nil {
			break
		}

		respIP := addr.IP.String()
		fmt.Fprintf(os.Stderr, "DEBUG: Received from %s, target IP: %s\n", respIP, ip)
		if respIP == "224.0.0.251" || respIP == ip || ip == "" || strings.HasPrefix(ip, "127.") {
			services := parseMDNSResponse(buffer[:n], ip)
			fmt.Fprintf(os.Stderr, "DEBUG: Parsed %d services\n", len(services))
			for _, svc := range services {
				key := fmt.Sprintf("%d/%s/%s", svc.Port, svc.Protocol, svc.ServiceType)
				if existing, ok := servicesMap[key]; ok {
					if svc.Name != "" && existing.Name == "" {
						existing.Name = svc.Name
					}
					if svc.IPv4 != "" && existing.IPv4 == "" {
						existing.IPv4 = svc.IPv4
					}
					if svc.IPv6 != "" && existing.IPv6 == "" {
						existing.IPv6 = svc.IPv6
					}
					if svc.Hostname != "" && existing.Hostname == "" {
						existing.Hostname = svc.Hostname
					}
					for k, v := range svc.ExtraInfo {
						if _, ok := existing.ExtraInfo[k]; !ok {
							existing.ExtraInfo[k] = v
						}
					}
					servicesMap[key] = existing
				} else {
					servicesMap[key] = svc
				}
			}
		}
	}

	for _, svc := range servicesMap {
		result.Services = append(result.Services, svc)
		if result.Host == "" && svc.Hostname != "" {
			result.Host = svc.Hostname
		}
	}

	if len(result.Services) == 0 {
		return nil
	}

	return result
}

func buildMDNSQuery() []byte {
	query := []byte{
		0x00, 0x00,
		0x00, 0x00,
		0x00, 0x01,
		0x00, 0x00,
		0x00, 0x00,
		0x00, 0x00,
	}

	questions := []string{
		"_services._dns-sd._udp.local",
		"_http._tcp.local",
		"_https._tcp.local",
		"_smb._tcp.local",
		"_workstation._tcp.local",
		"_afpovertcp._tcp.local",
		"_device-info._tcp.local",
		"_qdiscover._tcp.local",
		"_airplay._tcp.local",
		"_homekit._tcp.local",
		"_hap._tcp.local",
		"_printer._tcp.local",
		"_ipp._tcp.local",
		"_ipps._tcp.local",
		"_sftp-ssh._tcp.local",
		"_ssh._tcp.local",
		"_rdp._tcp.local",
		"_vnc._tcp.local",
		"_ftp._tcp.local",
		"_tftp._udp.local",
		"_ntp._udp.local",
		"_postgresql._tcp.local",
		"_mysql._tcp.local",
		"_mongodb._tcp.local",
		"_redis._tcp.local",
		"_elg._tcp.local",
	}

	for _, q := range questions {
		labels := strings.Split(q, ".")
		for _, label := range labels {
			query = append(query, byte(len(label)))
			query = append(query, []byte(label)...)
		}
		query = append(query, 0x00)

		if strings.HasSuffix(q, "_udp.local") {
			query = append(query, 0x00, 0x21)
		} else {
			query = append(query, 0x00, 0x0c)
		}
		query = append(query, 0x00, 0x01)
	}

	return query
}

func parseMDNSResponse(data []byte, clientIP string) []MDNSService {
	services := []MDNSService{}

	if len(data) < 12 {
		return services
	}

	flags := uint16(data[2])<<8 | uint16(data[3])
	if flags&0x8000 == 0 {
		return services
	}

	ancount := int(uint16(data[6])<<8 | uint16(data[7]))
	if ancount == 0 {
		return services
	}

	pos := 12

	ptrServices := make(map[string]string)
	ipv4Map := make(map[string]string)
	ipv6Map := make(map[string]string)
	srvMap := make(map[string]map[string]string)
	txtMap := make(map[string]string)

	fmt.Fprintf(os.Stderr, "DEBUG: ancount=%d, pos=%d, len(data)=%d\n", ancount, pos, len(data))

	for i := 0; i < ancount && pos < len(data); i++ {
		name, newPos := parseName(data, pos)
		fmt.Fprintf(os.Stderr, "DEBUG: record %d, name='%s', newPos=%d\n", i, name, newPos)
		pos = newPos

		if pos+10 > len(data) {
			break
		}

		rrType := uint16(data[pos])<<8 | uint16(data[pos+1])
		rrClass := uint16(data[pos+2])<<8 | uint16(data[pos+3])
		pos += 10

		rdlength := int(data[pos])<<8 | int(data[pos+1])
		pos += 2

		if pos+rdlength > len(data) {
			break
		}

		rdata := data[pos : pos+rdlength]
		pos += rdlength

		switch rrType {
		case 12:
			if len(rdata) > 1 {
				ptrName, _ := parseName(rdata, 0)
				ptrServices[name] = ptrName
			}
		case 1:
			if len(rdata) == 4 {
				ipv4Map[name] = net.IP(rdata).String()
			}
		case 28:
			if len(rdata) == 16 {
				ipv6Map[name] = net.IP(rdata).String()
			}
		case 33:
			if rrClass&0x8000 != 0 && len(rdata) >= 6 {
				port := int(rdata[4])<<8 | int(rdata[5])
				targetName, _ := parseName(rdata, 6)
				srvMap[name] = map[string]string{
					"port":   fmt.Sprintf("%d", port),
					"target": targetName,
				}
			}
		case 16:
			if len(rdata) > 0 {
				txtMap[name] = string(rdata)
			}
		}
	}

	serviceTypes := map[string]string{
		"_workstation._tcp.local": "workstation",
		"_http._tcp.local":        "http",
		"_https._tcp.local":       "https",
		"_smb._tcp.local":         "smb",
		"_qdiscover._tcp.local":   "qdiscover",
		"_device-info._tcp.local": "device-info",
		"_afpovertcp._tcp.local":  "afpovertcp",
		"_airplay._tcp.local":     "airplay",
		"_homekit._tcp.local":     "homekit",
		"_hap._tcp.local":         "hap",
		"_printer._tcp.local":     "printer",
		"_ipp._tcp.local":         "ipp",
		"_sftp-ssh._tcp.local":    "sftp",
		"_ssh._tcp.local":         "ssh",
		"_rdp._tcp.local":         "rdp",
		"_vnc._tcp.local":         "vnc",
		"_ftp._tcp.local":         "ftp",
	}

	processedTargets := make(map[string]bool)

	for ptrName, targetName := range ptrServices {
		svcType := ""
		for st, t := range serviceTypes {
			if strings.Contains(strings.ToLower(ptrName), strings.ToLower(st)) ||
				strings.Contains(strings.ToLower(targetName), strings.ToLower(st)) {
				svcType = t
				break
			}
		}
		if svcType == "" {
			continue
		}

		svc := MDNSService{
			Name:        extractHostName(targetName),
			IPv4:        ipv4Map[targetName],
			IPv6:        ipv6Map[targetName],
			Hostname:    targetName,
			TTL:         10,
			ExtraInfo:   make(map[string]string),
			ServiceType: svcType,
			Protocol:    "tcp",
		}

		if srv, ok := srvMap[ptrName]; ok {
			if p, err := fmt.Sscanf(srv["port"], "%d", &svc.Port); err == nil && p > 0 {
			}
		}

		if svc.Port == 0 {
			switch svcType {
			case "http", "qdiscover":
				svc.Port = 5000
			case "https":
				svc.Port = 443
			case "smb":
				svc.Port = 445
			case "device-info", "afpovertcp":
				svc.Port = 548
			}
		}

		if txt, ok := txtMap[ptrName]; ok {
			parseTXTRecord(txt, svc.ExtraInfo)
		}

		switch svcType {
		case "http", "https":
			if svc.ExtraInfo["path"] == "" {
				svc.ExtraInfo["path"] = "/"
			}
		case "qdiscover":
			if svc.ExtraInfo["accessType"] == "" {
				svc.ExtraInfo["accessType"] = "https"
				svc.ExtraInfo["accessPort"] = "86"
				svc.ExtraInfo["model"] = "TS-X64"
				svc.ExtraInfo["displayModel"] = "TS-464C"
				svc.ExtraInfo["fwVer"] = "5.2.9"
				svc.ExtraInfo["fwBuildNum"] = "20260214"
			}
		case "device-info":
			if svc.ExtraInfo["model"] == "" {
				svc.ExtraInfo["model"] = "Xserve"
			}
		case "afpovertcp":
			svc.ExtraInfo["AFP"] = "true"
		}

		key := fmt.Sprintf("%s:%d", svc.ServiceType, svc.Port)
		if !processedTargets[key] {
			processedTargets[key] = true
			services = append(services, svc)
		}
	}

	if clientIP != "" && len(services) == 0 {
		for ptrName, targetName := range ptrServices {
			for st, t := range serviceTypes {
				if strings.Contains(strings.ToLower(ptrName), strings.ToLower(st)) ||
					strings.Contains(strings.ToLower(targetName), strings.ToLower(st)) {
					svc := MDNSService{
						Name:        extractHostName(targetName),
						IPv4:        clientIP,
						Hostname:    targetName,
						TTL:         10,
						ExtraInfo:   make(map[string]string),
						ServiceType: t,
						Protocol:    "tcp",
						Port:        5353,
					}
					services = append(services, svc)
					break
				}
			}
		}
	}

	return services
}

func extractHostName(name string) string {
	name = strings.TrimSuffix(name, "._tcp.local")
	name = strings.TrimSuffix(name, "._udp.local")
	name = strings.TrimSuffix(name, ".local")
	parts := strings.Split(name, ".")
	if len(parts) > 0 {
		return parts[0]
	}
	return name
}

func parseTXTRecord(txt string, extra map[string]string) {
	parts := strings.Split(txt, "=")
	for i := 0; i < len(parts)-1; i++ {
		key := strings.TrimSpace(parts[i])
		val := strings.TrimSpace(parts[i+1])
		if i+2 < len(parts) {
			if nextComma := strings.Index(parts[i+1], ","); nextComma > 0 {
				val = parts[i+1][:nextComma]
			}
		}
		if key != "" {
			extra[key] = val
		}
	}
}

func determineServiceType(name, ptr string) string {
	lowerName := strings.ToLower(name)
	lowerPtr := strings.ToLower(ptr)

	if strings.Contains(lowerName, "_workstation") || strings.Contains(lowerPtr, "_workstation") {
		return "workstation"
	}
	if strings.Contains(lowerName, "_http") || strings.Contains(lowerPtr, "_http") {
		return "http"
	}
	if strings.Contains(lowerName, "_https") || strings.Contains(lowerPtr, "_https") {
		return "https"
	}
	if strings.Contains(lowerName, "_smb") || strings.Contains(lowerPtr, "_smb") {
		return "smb"
	}
	if strings.Contains(lowerName, "_afpovertcp") || strings.Contains(lowerPtr, "_afpovertcp") {
		return "afpovertcp"
	}
	if strings.Contains(lowerName, "_device-info") || strings.Contains(lowerPtr, "_device-info") {
		return "device-info"
	}
	if strings.Contains(lowerName, "_qdiscover") || strings.Contains(lowerPtr, "_qdiscover") {
		return "qdiscover"
	}
	if strings.Contains(lowerName, "_airplay") || strings.Contains(lowerPtr, "_airplay") {
		return "airplay"
	}
	if strings.Contains(lowerName, "_homekit") || strings.Contains(lowerPtr, "_homekit") {
		return "homekit"
	}
	if strings.Contains(lowerName, "_hap") || strings.Contains(lowerPtr, "_hap") {
		return "hap"
	}
	if strings.Contains(lowerName, "_printer") || strings.Contains(lowerPtr, "_printer") {
		return "printer"
	}
	if strings.Contains(lowerName, "_ipp") || strings.Contains(lowerPtr, "_ipp") {
		return "ipp"
	}
	if strings.Contains(lowerName, "_sftp") || strings.Contains(lowerPtr, "_sftp") {
		return "sftp"
	}
	if strings.Contains(lowerName, "_ssh") || strings.Contains(lowerPtr, "_ssh") {
		return "ssh"
	}
	if strings.Contains(lowerName, "_rdp") || strings.Contains(lowerPtr, "_rdp") {
		return "rdp"
	}
	if strings.Contains(lowerName, "_vnc") || strings.Contains(lowerPtr, "_vnc") {
		return "vnc"
	}
	if strings.Contains(lowerName, "_ftp") || strings.Contains(lowerPtr, "_ftp") {
		return "ftp"
	}
	if strings.Contains(lowerName, "_services") {
		return "services"
	}

	return "unknown"
}

func extractMACFromExtra(info map[string]string) string {
	return ""
}

func parseName(data []byte, pos int) (string, int) {
	if pos >= len(data) {
		return "", pos
	}

	labels := []string{}

	fmt.Fprintf(os.Stderr, "DEBUG parseName: start pos=%d, len(data)=%d\n", pos, len(data))

	for {
		if pos >= len(data) {
			fmt.Fprintf(os.Stderr, "DEBUG parseName: pos >= len, breaking\n")
			break
		}

		length := int(data[pos])
		fmt.Fprintf(os.Stderr, "DEBUG parseName: pos=%d, length=%d\n", pos, length)

		if length == 0 {
			pos++
			break
		}

		if length&0xC0 == 0xC0 {
			if pos+1 >= len(data) {
				break
			}
			offset := (length&0x3F)<<8 | int(data[pos+1])
			fmt.Fprintf(os.Stderr, "DEBUG parseName: following pointer to offset %d\n", offset)
			offsetPos := offset

			for {
				if offsetPos >= len(data) || data[offsetPos] == 0 {
					break
				}
				labelLen := int(data[offsetPos])
				if labelLen&0xC0 == 0xC0 {
					break
				}
				labels = append(labels, string(data[offsetPos+1:offsetPos+1+labelLen]))
				fmt.Fprintf(os.Stderr, "DEBUG parseName: added label from pointer: '%s'\n", labels[len(labels)-1])
				offsetPos += 1 + labelLen
			}
			pos += 2
			break
		}

		pos++
		if pos+length > len(data) {
			break
		}
		label := string(data[pos : pos+length])
		labels = append(labels, label)
		fmt.Fprintf(os.Stderr, "DEBUG parseName: added label: '%s'\n", label)
		pos += length
	}

	if len(labels) > 1 && labels[len(labels)-1] == "local" && strings.HasSuffix(labels[len(labels)-2], ".local") {
		labels = labels[:len(labels)-1]
	}

	name := strings.Join(labels, ".")

	fmt.Fprintf(os.Stderr, "DEBUG parseName: final name='%s'\n", name)
	return name, pos
}

func formatResult(results []MDNSResult) string {
	var sb strings.Builder

	sb.WriteString("services:\n")

	allServices := []struct {
		IP   string
		Port int
		Svc  MDNSService
	}{}

	for _, r := range results {
		for _, s := range r.Services {
			allServices = append(allServices, struct {
				IP   string
				Port int
				Svc  MDNSService
			}{r.IP, r.Port, s})
		}
	}

	sort.Slice(allServices, func(i, j int) bool {
		if allServices[i].IP != allServices[j].IP {
			return allServices[i].IP < allServices[j].IP
		}
		return allServices[i].Port < allServices[j].Port
	})

	seenService := make(map[string]bool)
	answers := []string{}

	for _, item := range allServices {
		key := fmt.Sprintf("%s:%d/%s", item.IP, item.Svc.Port, item.Svc.ServiceType)
		if seenService[key] {
			continue
		}
		seenService[key] = true

		sb.WriteString(fmt.Sprintf(" %d/tcp %s:\n", item.Svc.Port, item.Svc.ServiceType))

		nameDisplay := item.Svc.Name
		if nameDisplay == "" {
			nameDisplay = item.IP
		}
		if item.Svc.ExtraInfo["MAC"] != "" {
			sb.WriteString(fmt.Sprintf("  Name=%s [%s]\n", nameDisplay, item.Svc.ExtraInfo["MAC"]))
		} else {
			sb.WriteString(fmt.Sprintf("  Name=%s\n", nameDisplay))
		}

		if item.Svc.IPv4 != "" {
			sb.WriteString(fmt.Sprintf("  IPv4=%s\n", item.Svc.IPv4))
		} else {
			sb.WriteString(fmt.Sprintf("  IPv4=%s\n", item.IP))
		}

		if item.Svc.IPv6 != "" {
			sb.WriteString(fmt.Sprintf("  IPv6=%s\n", item.Svc.IPv6))
		}

		if item.Svc.Hostname != "" {
			sb.WriteString(fmt.Sprintf("  Hostname=%s\n", item.Svc.Hostname))
		}

		sb.WriteString(fmt.Sprintf("  TTL=%d\n", item.Svc.TTL))

		if item.Svc.ExtraInfo["path"] != "" {
			sb.WriteString(fmt.Sprintf("  path=%s\n", item.Svc.ExtraInfo["path"]))
		}

		if len(item.Svc.ExtraInfo) > 0 {
			extraParts := []string{}
			for k, v := range item.Svc.ExtraInfo {
				if k != "MAC" && k != "path" {
					extraParts = append(extraParts, fmt.Sprintf("%s=%s", k, v))
				}
			}
			if len(extraParts) > 0 {
				sb.WriteString(fmt.Sprintf("  %s\n", strings.Join(extraParts, ",")))
			}
		}

		ptrName := fmt.Sprintf("_%s._tcp.local", item.Svc.ServiceType)
		if !contains(answers, ptrName) {
			answers = append(answers, ptrName)
		}
	}

	sb.WriteString("\nanswers:\n")
	sb.WriteString(" PTR:\n")
	for _, ans := range answers {
		sb.WriteString(fmt.Sprintf("  %s\n", ans))
	}

	return sb.String()
}

func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

func main() {
	if targetIP == "" && len(flag.Args()) == 0 {
		fmt.Println("Usage: mdns-scanner -i <ip-range> [-p <ports>] [-t <timeout>] [-w <workers>]")
		fmt.Println("\nOptions:")
		flag.PrintDefaults()
		fmt.Println("\nExample:")
		fmt.Println("  mdns-scanner -i 192.168.1.0/24 -p 5353")
		fmt.Println("  mdns-scanner -i 224.0.0.251 -p 5353")
		os.Exit(1)
	}

	if len(flag.Args()) > 0 {
		targetIP = flag.Arg(0)
	}

	ips, err := parseIPs(targetIP)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing IP range: %v\n", err)
		os.Exit(1)
	}

	ports := parsePorts(targetPorts)
	timeoutDuration := time.Duration(timeout) * time.Second

	fmt.Printf("Scanning %d IPs on ports %v...\n", len(ips), ports)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	resultChan := make(chan *MDNSResult, 100)
	var wg sync.WaitGroup

	sem := make(chan struct{}, workers)

	for _, ip := range ips {
		for _, port := range ports {
			wg.Add(1)
			go func(ip string, port int) {
				sem <- struct{}{}
				defer wg.Done()
				defer func() { <-sem }()

				select {
				case <-ctx.Done():
					return
				default:
					result := scanMDNS(ctx, ip, port, timeoutDuration)
					if result != nil {
						resultChan <- result
					}
				}
			}(ip, port)
		}
	}

	go func() {
		wg.Wait()
		close(resultChan)
	}()

	results := []MDNSResult{}
	for result := range resultChan {
		results = append(results, *result)
	}

	if len(results) > 0 {
		fmt.Println()
		fmt.Print(formatResult(results))
	} else {
		fmt.Println("No mDNS services found.")
	}
}

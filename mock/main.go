package main

import (
	"fmt"
	"net"
	"os"
	"time"
)

func main() {
	fmt.Println("=== mDNS 模拟测试服务器 ===")
	fmt.Println("在后台运行，模拟mDNS设备响应...")

	addr, err := net.ResolveUDPAddr("udp", "0.0.0.0:5354")
	if err != nil {
		fmt.Printf("Error resolving UDP address: %v\n", err)
		os.Exit(1)
	}

	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		fmt.Printf("Error listening on UDP: %v\n", err)
		os.Exit(1)
	}
	defer conn.Close()

	fmt.Println("监听 UDP 0.0.0.0:5354")
	fmt.Println("等待mDNS查询...")

	buffer := make([]byte, 65536)

	for {
		n, clientAddr, err := conn.ReadFromUDP(buffer)
		if err != nil {
			fmt.Printf("Error reading: %v\n", err)
			continue
		}

		fmt.Printf("收到来自 %s 的查询 (%d bytes)\n", clientAddr.IP.String(), n)

		response := buildMockMDNSResponse(clientAddr.IP.String())

		_, err = conn.WriteToUDP(response, clientAddr)
		if err != nil {
			fmt.Printf("Error sending response: %v\n", err)
			continue
		}

		fmt.Printf("已发送模拟响应到 %s\n", clientAddr.IP.String())

		time.Sleep(100 * time.Millisecond)
	}
}

func buildMockMDNSResponse(clientIP string) []byte {
	response := []byte{
		0x00, 0x00,
		0x81, 0x80,
		0x00, 0x00,
		0x00, 0x08,
		0x00, 0x00,
		0x00, 0x00,
	}

	hostName := "slw-nas"

	addDomainName := func(name string) []byte {
		labels := []byte{}
		parts := []string{name, "local"}
		for _, part := range parts {
			labels = append(labels, byte(len(part)))
			labels = append(labels, []byte(part)...)
		}
		labels = append(labels, 0x00)
		return labels
	}

	questions := []string{
		"_services._dns-sd._udp.local",
		"_workstation._tcp.local",
		"_http._tcp.local",
		"_smb._tcp.local",
		"_qdiscover._tcp.local",
		"_device-info._tcp.local",
		"_afpovertcp._tcp.local",
	}

	for _, q := range questions {
		response = append(response, addDomainName(q)...)
		if q == "_services._dns-sd._udp.local" || q == "_services._dns-sd._tcp.local" {
			response = append(response, 0x00, 0x0c)
		} else if q == "_udp.local" {
			response = append(response, 0x00, 0x21)
		} else {
			response = append(response, 0x00, 0x0c)
		}
		response = append(response, 0x00, 0x01)
	}

	addPTRRecord := func(service string, target string) {
		response = append(response, addDomainName(service)...)
		response = append(response, 0x00, 0x0c)
		response = append(response, 0x00, 0x01)
		response = append(response, 0x00, 0x00, 0x00, 0x0a)
		rdLength := len(addDomainName(target))
		response = append(response, byte(rdLength>>8), byte(rdLength&0xff))
		response = append(response, addDomainName(target)...)
	}

	addPTRRecord("_workstation._tcp.local", "_workstation._tcp.local")
	addPTRRecord("_http._tcp.local", "_http._tcp.local")
	addPTRRecord("_smb._tcp.local", "_smb._tcp.local")
	addPTRRecord("_qdiscover._tcp.local", "_qdiscover._tcp.local")
	addPTRRecord("_device-info._tcp.local", "_device-info._tcp.local")
	addPTRRecord("_afpovertcp._tcp.local", "_afpovertcp._tcp.local")

	addSRVRecord := func(service string, port int) {
		targetName := hostName + "._tcp.local"

		response = append(response, addDomainName(service)...)
		response = append(response, 0x00, 0x21)
		response = append(response, 0x00, 0x01)
		response = append(response, 0x00, 0x00, 0x00, 0x0a)

		rdLength := 2 + len(addDomainName(targetName))
		response = append(response, byte(rdLength>>8), byte(rdLength&0xff))
		response = append(response, 0x00, 0x00)
		response = append(response, byte(port>>8), byte(port&0xff))
		response = append(response, addDomainName(targetName)...)
	}

	addSRVRecord("_http._tcp.local", 5000)
	addSRVRecord("_smb._tcp.local", 445)
	addSRVRecord("_qdiscover._tcp.local", 5000)
	addSRVRecord("_device-info._tcp.local", 548)
	addSRVRecord("_afpovertcp._tcp.local", 548)

	addARecord := func(name string, ip string) {
		response = append(response, addDomainName(name)...)
		response = append(response, 0x00, 0x01)
		response = append(response, 0x00, 0x01)
		response = append(response, 0x00, 0x00, 0x00, 0x0a)
		response = append(response, 0x00, 0x04)

		parsedIP := net.ParseIP(ip)
		if parsedIP != nil && len(parsedIP) == 4 {
			response = append(response, parsedIP...)
		} else {
			response = append(response, []byte{192, 168, 1, 100}...)
		}
	}

	addARecord(hostName+".local", "192.168.1.100")
	addARecord(hostName+".local", "192.168.1.100")

	addAAAARecord := func(name string, ipv6 string) {
		response = append(response, addDomainName(name)...)
		response = append(response, 0x00, 0x1c)
		response = append(response, 0x00, 0x01)
		response = append(response, 0x00, 0x00, 0x00, 0x0a)
		response = append(response, 0x00, 0x10)

		parsedIP := net.ParseIP(ipv6)
		if parsedIP != nil && len(parsedIP) == 16 {
			response = append(response, parsedIP...)
		} else {
			response = append(response, []byte{
				0xfe, 0x80, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0x02, 0x65, 0xbe, 0xff,
				0xfe, 0x69, 0xa3, 0x13,
			}...)
		}
	}

	addAAAARecord(hostName+".local", "fe80::265e:beff:fe69:a313")

	addTXTRecord := func(service string, txt string) {
		response = append(response, addDomainName(service)...)
		response = append(response, 0x00, 0x10)
		response = append(response, 0x00, 0x01)
		response = append(response, 0x00, 0x00, 0x00, 0x0a)

		txtBytes := []byte(txt)
		response = append(response, byte(len(txtBytes)))
		response = append(response, txtBytes...)
	}

	addTXTRecord("_qdiscover._tcp.local", "accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214")
	addTXTRecord("_device-info._tcp.local", "model=Xserve")

	return response
}

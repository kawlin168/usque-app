import Darwin
import Foundation
import Network
import NetworkExtension

private final class TunnelPhysicalNetworkMonitor {
    private let lock = NSLock()
    private let monitor = Network.NWPathMonitor()
    private let queue = DispatchQueue(label: "io.github.georgexie2333.usque.tunnel.path")
    private var activeInterfaceIndex: UInt32 = 0
    private var currentGeneration: UInt64 = 1
    var onNetworkChanged: ((UInt64) -> Void)?

    func start() {
        monitor.pathUpdateHandler = { [weak self] path in
            self?.handlePath(path)
        }
        monitor.start(queue: queue)
    }

    func stop() {
        monitor.cancel()
    }

    var interfaceIndex: UInt32 {
        lock.lock()
        defer { lock.unlock() }
        return activeInterfaceIndex
    }

    var generation: UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return currentGeneration
    }

    private func handlePath(_ path: Network.NWPath) {
        let physical = path.availableInterfaces.first(where: { iface in
            switch iface.type {
            case .wifi, .cellular, .wiredEthernet:
                let name = iface.name
                return !name.hasPrefix("utun") && !name.hasPrefix("ipsec") && !name.hasPrefix("ppp")
            default:
                return false
            }
        })
        let nextIndex = physical.flatMap { UInt32(exactly: $0.index) } ?? 0
        var notifyGeneration: UInt64?
        lock.lock()
        if nextIndex != activeInterfaceIndex {
            activeInterfaceIndex = nextIndex
            currentGeneration &+= 1
            notifyGeneration = currentGeneration
        }
        lock.unlock()
        if let gen = notifyGeneration {
            onNetworkChanged?(gen)
        }
    }
}

private final class TunnelErrorBox {
    private let lock = NSLock()
    private var stored: Error?
    var error: Error? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return stored
        }
        set {
            lock.lock()
            stored = newValue
            lock.unlock()
        }
    }
}

@objc(PacketTunnelProvider)
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let physicalMonitor = TunnelPhysicalNetworkMonitor()
    private let ioQueue = DispatchQueue(label: "io.github.georgexie2333.usque.tunnel.io", qos: .userInitiated)
    private let tunnelLock = NSLock()
    private var tunnel: OpaquePointer?
    private var running = false
    private var readInFlight = false

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        physicalMonitor.onNetworkChanged = { [weak self] generation in
            guard let self else { return }
            self.tunnelLock.lock()
            if let handle = self.tunnel {
                usque_ios_tunnel_network_changed(handle, generation)
            }
            self.tunnelLock.unlock()
        }
        physicalMonitor.start()

        guard let sessionJson = resolveSessionJson(options: options),
              let sessionData = sessionJson.data(using: .utf8),
              !sessionData.isEmpty
        else {
            physicalMonitor.stop()
            completionHandler(
                NSError(
                    domain: "io.github.georgexie2333.usque.tunnel",
                    code: 1,
                    userInfo: [NSLocalizedDescriptionKey: "Missing VPN session configuration."]
                )
            )
            return
        }

        let context = Unmanaged.passUnretained(self).toOpaque()
        let created = usque_ios_tunnel_create(
            { ctx, jsonPtr, jsonLen, outBuf, outCap, outLen in
                guard let ctx, let jsonPtr else { return -1 }
                let provider = Unmanaged<PacketTunnelProvider>.fromOpaque(ctx).takeUnretainedValue()
                return provider.handlePlatformCallback(
                    Data(bytes: jsonPtr, count: jsonLen),
                    outBuf: outBuf,
                    outCap: outCap,
                    outLen: outLen
                )
            },
            { ctx, slabPtr, slabLen in
                guard let ctx, let slabPtr, slabLen > 0 else { return }
                let provider = Unmanaged<PacketTunnelProvider>.fromOpaque(ctx).takeUnretainedValue()
                provider.handleOutboundSlab(slabPtr: slabPtr, slabLen: slabLen)
            },
            context
        )

        guard let handle = created else {
            physicalMonitor.stop()
            completionHandler(
                NSError(
                    domain: "io.github.georgexie2333.usque.tunnel",
                    code: 2,
                    userInfo: [NSLocalizedDescriptionKey: "Failed to initialize Rust tunnel runtime."]
                )
            )
            return
        }

        tunnelLock.lock()
        self.tunnel = handle
        tunnelLock.unlock()

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            self.tunnelLock.lock()
            let activeHandle = self.tunnel
            self.tunnelLock.unlock()
            guard let activeHandle else { return }
            var errBuf = UsqueIosBuffer(data: nil, len: 0)
            let status = sessionData.withUnsafeBytes { rawBuf -> Int32 in
                let ptr = rawBuf.bindMemory(to: UInt8.self).baseAddress
                return usque_ios_tunnel_start(activeHandle, ptr, sessionData.count, &errBuf)
            }
            defer { usque_ios_buffer_free(errBuf) }

            if status != 0 {
                let detail: String
                if let errPtr = errBuf.data, errBuf.len > 0 {
                    detail = String(decoding: UnsafeBufferPointer(start: errPtr, count: errBuf.len), as: UTF8.self)
                } else {
                    detail = "TUNNEL_START_FAILED"
                }
                self.cleanupTunnel()
                completionHandler(
                    NSError(
                        domain: "io.github.georgexie2333.usque.tunnel",
                        code: Int(status),
                        userInfo: [NSLocalizedDescriptionKey: detail]
                    )
                )
                return
            }

            self.ioQueue.async {
                self.running = true
                self.pumpReadPackets()
            }
            completionHandler(nil)
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        ioQueue.async { [weak self] in
            self?.running = false
            self?.cleanupTunnel()
            completionHandler()
        }
    }

    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        guard let completionHandler else { return }
        guard let request = (try? JSONSerialization.jsonObject(with: messageData)) as? [String: Any],
              let action = request["action"] as? String
        else {
            completionHandler(nil)
            return
        }

        tunnelLock.lock()
        guard let handle = tunnel else {
            tunnelLock.unlock()
            completionHandler(Data("{\"phase\":\"disconnected\"}".utf8))
            return
        }

        switch action {
        case "snapshot":
            var out = UsqueIosBuffer(data: nil, len: 0)
            let rc = usque_ios_tunnel_snapshot(handle, &out)
            tunnelLock.unlock()
            defer { usque_ios_buffer_free(out) }
            if rc == 0, let ptr = out.data, out.len > 0 {
                completionHandler(Data(bytes: ptr, count: out.len))
            } else {
                completionHandler(Data("{\"phase\":\"disconnected\"}".utf8))
            }

        case "reconfigure":
            let profileObj = request["profile"] ?? [:]
            let profileData = (try? JSONSerialization.data(withJSONObject: profileObj)) ?? Data()
            var out = UsqueIosBuffer(data: nil, len: 0)
            let rc = profileData.withUnsafeBytes { raw -> Int32 in
                usque_ios_tunnel_reconfigure(
                    handle,
                    raw.bindMemory(to: UInt8.self).baseAddress,
                    profileData.count,
                    &out
                )
            }
            tunnelLock.unlock()
            defer { usque_ios_buffer_free(out) }
            if let ptr = out.data, out.len > 0 {
                completionHandler(Data(bytes: ptr, count: out.len))
            } else {
                completionHandler(Data("{\"code\":\(rc)}".utf8))
            }

        case "wake":
            let gen = physicalMonitor.generation
            usque_ios_tunnel_network_changed(handle, gen)
            tunnelLock.unlock()
            completionHandler(Data("{\"ok\":true}".utf8))

        default:
            tunnelLock.unlock()
            completionHandler(nil)
        }
    }

    override func wake() {
        tunnelLock.lock()
        if let handle = tunnel {
            usque_ios_tunnel_network_changed(handle, physicalMonitor.generation)
        }
        tunnelLock.unlock()
    }

    private func cleanupTunnel() {
        physicalMonitor.stop()
        tunnelLock.lock()
        let handle = tunnel
        tunnel = nil
        tunnelLock.unlock()
        if let handle {
            usque_ios_tunnel_stop(handle)
            usque_ios_tunnel_destroy(handle)
        }
    }

    private func resolveSessionJson(options: [String: NSObject]?) -> String? {
        if let direct = options?["session_json"] as? String, !direct.isEmpty {
            return direct
        }
        if let proto = protocolConfiguration as? NETunnelProviderProtocol,
           let saved = proto.providerConfiguration?["session_json"] as? String,
           !saved.isEmpty
        {
            return saved
        }
        for groupId in candidateAppGroups() {
            if let dir = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: groupId) {
                let file = dir.appendingPathComponent("usque_config/pending-session.json")
                if let text = try? String(contentsOf: file, encoding: .utf8), !text.isEmpty {
                    return text
                }
            }
        }
        return nil
    }

    private func candidateAppGroups() -> [String] {
        var groups = ["group.io.github.georgexie2333.usque"]
        if let bundleId = Bundle.main.bundleIdentifier {
            let parts = bundleId.split(separator: ".")
            if parts.count > 1 {
                let parentId = parts.dropLast().joined(separator: ".")
                let dynamicGroup = "group.\(parentId)"
                if !groups.contains(dynamicGroup) {
                    groups.insert(dynamicGroup, at: 0)
                }
            }
        }
        return groups
    }

    private func pumpReadPackets() {
        guard running, !readInFlight else { return }
        readInFlight = true
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self else { return }
            self.ioQueue.async {
                self.readInFlight = false
                guard self.running else { return }
                self.forwardInboundPackets(packets, index: 0)
            }
        }
    }

    private func forwardInboundPackets(_ packets: [Data], index: Int) {
        guard running else { return }
        if index >= packets.count {
            pumpReadPackets()
            return
        }

        // Pack a batch into [u16_le length, packet_bytes...] slab.
        var slab = Data()
        var cursor = index
        var totalBytes = 0
        while cursor < packets.count {
            let pkt = packets[cursor]
            if pkt.isEmpty || pkt.count > 65535 {
                cursor += 1
                continue
            }
            if totalBytes > 0 && totalBytes + pkt.count > 64 * 1024 {
                break
            }
            var lenLE = UInt16(pkt.count).littleEndian
            withUnsafeBytes(of: &lenLE) { slab.append(contentsOf: $0) }
            slab.append(pkt)
            totalBytes += pkt.count
            cursor += 1
        }

        if slab.isEmpty {
            pumpReadPackets()
            return
        }

        tunnelLock.lock()
        let handle = tunnel
        tunnelLock.unlock()
        guard let handle else { return }

        let rc = slab.withUnsafeBytes { raw -> Int32 in
            usque_ios_tunnel_send_packets(
                handle,
                raw.bindMemory(to: UInt8.self).baseAddress,
                slab.count
            )
        }

        if rc == -2 {
            // Bounded backpressure: retry after 2ms without dropping packets.
            ioQueue.asyncAfter(deadline: .now() + .milliseconds(2)) { [weak self] in
                self?.forwardInboundPackets(packets, index: index)
            }
            return
        }

        if rc < 0 {
            return
        }

        if cursor < packets.count {
            forwardInboundPackets(packets, index: cursor)
        } else {
            pumpReadPackets()
        }
    }

    private func handleOutboundSlab(slabPtr: UnsafePointer<UInt8>, slabLen: Int) {
        var packets: [Data] = []
        var protocols: [NSNumber] = []
        packets.reserveCapacity(32)
        protocols.reserveCapacity(32)

        var offset = 0
        while offset + 2 <= slabLen {
            let pktLen = Int(slabPtr[offset]) | (Int(slabPtr[offset + 1]) << 8)
            offset += 2
            guard pktLen > 0, offset + pktLen <= slabLen else { break }
            let firstByte = slabPtr[offset]
            let version = firstByte >> 4
            if version == 4 || version == 6 {
                packets.append(Data(bytes: slabPtr.advanced(by: offset), count: pktLen))
                protocols.append(NSNumber(value: version == 6 ? AF_INET6 : AF_INET))
            }
            offset += pktLen
        }

        if !packets.isEmpty {
            _ = packetFlow.writePackets(packets, withProtocols: protocols)
        }
    }

    private func handlePlatformCallback(
        _ data: Data,
        outBuf: UnsafeMutablePointer<UInt8>?,
        outCap: Int,
        outLen: UnsafeMutablePointer<Int>?
    ) -> Int32 {
        guard let req = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let type = req["type"] as? String
        else {
            return -1
        }

        switch type {
        case "protect_socket":
            guard let fdVal = req["fd"] as? Int else { return -1 }
            let fd = Int32(fdVal)
            let isIpv6 = (req["ipv6"] as? Bool) ?? false
            var one: Int32 = 1
            _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
            var ifIndex = physicalMonitor.interfaceIndex
            if ifIndex == 0 {
                ifIndex = fallbackPhysicalInterfaceIndex()
            }
            guard ifIndex > 0 else { return -1 }
            let rc: Int32
            if isIpv6 {
                rc = setsockopt(
                    fd,
                    IPPROTO_IPV6,
                    IPV6_BOUND_IF,
                    &ifIndex,
                    socklen_t(MemoryLayout<UInt32>.size)
                )
            } else {
                rc = setsockopt(
                    fd,
                    IPPROTO_IP,
                    IP_BOUND_IF,
                    &ifIndex,
                    socklen_t(MemoryLayout<UInt32>.size)
                )
            }
            return rc == 0 ? 0 : -1

        case "configure_network":
            return applyNetworkSettings(req)

        case "resolve_host":
            guard let host = req["host"] as? String,
                  let port = req["port"] as? Int,
                  let outBuf,
                  let outLen
            else {
                return -1
            }
            let resolved = resolveHostAddresses(host: host, port: UInt16(clamping: port))
            guard !resolved.isEmpty,
                  let encoded = try? JSONSerialization.data(withJSONObject: resolved),
                  encoded.count <= outCap
            else {
                return -1
            }
            encoded.copyBytes(to: outBuf, count: encoded.count)
            outLen.pointee = encoded.count
            return 0

        default:
            return 0
        }
    }

    private func applyNetworkSettings(_ req: [String: Any]) -> Int32 {
        let remoteAddress = (req["remote_address"] as? String) ?? "162.159.198.1"
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remoteAddress)
        let allowLan = (req["allow_lan"] as? Bool) ?? false

        if let v4 = req["assigned_ipv4"] as? String, !v4.isEmpty {
            let ipv4 = NEIPv4Settings(addresses: [v4], subnetMasks: ["255.255.255.255"])
            ipv4.includedRoutes = [NEIPv4Route.default()]
            if allowLan {
                ipv4.excludedRoutes = [
                    NEIPv4Route(destinationAddress: "10.0.0.0", subnetMask: "255.0.0.0"),
                    NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
                    NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0"),
                    NEIPv4Route(destinationAddress: "169.254.0.0", subnetMask: "255.255.0.0"),
                ]
            }
            settings.ipv4Settings = ipv4
        }

        if let v6 = req["assigned_ipv6"] as? String, !v6.isEmpty {
            let ipv6 = NEIPv6Settings(addresses: [v6], networkPrefixLengths: [NSNumber(value: 128)])
            ipv6.includedRoutes = [NEIPv6Route.default()]
            if allowLan {
                ipv6.excludedRoutes = [
                    NEIPv6Route(destinationAddress: "fe80::", networkPrefixLength: NSNumber(value: 10)),
                    NEIPv6Route(destinationAddress: "fc00::", networkPrefixLength: NSNumber(value: 7)),
                ]
            }
            settings.ipv6Settings = ipv6
        }

        let dnsServers = (req["dns_servers"] as? [String])?.filter { !$0.isEmpty } ?? ["1.1.1.1", "2606:4700:4700::1111"]
        let dns = NEDNSSettings(servers: dnsServers)
        dns.matchDomains = [""]
        settings.dnsSettings = dns

        let mtu = (req["mtu"] as? Int) ?? 1280
        settings.mtu = NSNumber(value: max(1280, min(mtu, 1500)))

        let sema = DispatchSemaphore(value: 0)
        let box = TunnelErrorBox()
        setTunnelNetworkSettings(settings) { error in
            box.error = error
            sema.signal()
        }
        guard sema.wait(timeout: .now() + 15) == .success, box.error == nil else {
            return -1
        }
        return 0
    }

    private func fallbackPhysicalInterfaceIndex() -> UInt32 {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { return 0 }
        defer { freeifaddrs(first) }
        var cur: UnsafeMutablePointer<ifaddrs>? = first
        while let entry = cur?.pointee {
            defer { cur = entry.ifa_next }
            let flags = Int32(entry.ifa_flags)
            guard (flags & IFF_UP) != 0, (flags & IFF_LOOPBACK) == 0,
                  let addr = entry.ifa_addr,
                  addr.pointee.sa_family == UInt8(AF_INET) || addr.pointee.sa_family == UInt8(AF_INET6)
            else {
                continue
            }
            let name = String(cString: entry.ifa_name)
            if name.hasPrefix("en") || name.hasPrefix("pdp_ip") {
                let idx = if_nametoindex(entry.ifa_name)
                if idx > 0 {
                    return idx
                }
            }
        }
        return 0
    }

    private func resolveHostAddresses(host: String, port: UInt16) -> [String] {
        var hints = addrinfo()
        hints.ai_socktype = SOCK_DGRAM
        hints.ai_family = AF_UNSPEC
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, String(port), &hints, &res) == 0, let first = res else {
            return []
        }
        defer { freeaddrinfo(first) }
        var results: [String] = []
        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let info = cur?.pointee {
            defer { cur = info.ai_next }
            guard let addr = info.ai_addr else { continue }
            var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(
                addr,
                info.ai_addrlen,
                &hostBuf,
                socklen_t(hostBuf.count),
                nil,
                0,
                NI_NUMERICHOST
            ) == 0 {
                let ip = String(cString: hostBuf)
                let formatted = info.ai_family == AF_INET6 ? "[\(ip)]:\(port)" : "\(ip):\(port)"
                if !results.contains(formatted) {
                    results.append(formatted)
                }
            }
        }
        return results
    }
}

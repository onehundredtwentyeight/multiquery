package analyzer

import (
	"fmt"
	"strings"

	"github.com/onehundredtwentyeight/multiquery/internal/config"
	"github.com/onehundredtwentyeight/multiquery/internal/model"
)

// Analyze performs pure, deterministic Layer-2 diagnostics over collected Layer-1 measurement data.
func Analyze(report *model.Report, canaries []config.CanaryDomain, dnsOnly bool) model.Analysis {
	out := model.Analysis{}

	// 1. Evaluate health of each DNS resolver from canary probes.
	healthMap, healthReasonMap := evaluateCanaries(report.CanaryResults, canaries)

	// 2. Determine which IPs were returned by healthy encrypted DNS (DoH/DoT) as trust anchors.
	encryptedIPs := make(map[string]bool)
	healthyAnyRecord := false
	for _, r := range report.DNSResults {
		if r.Error != "" {
			if r.Resolver.Protocol == model.ProtoDoH || r.Resolver.Protocol == model.ProtoDoT {
				out.HasBlockedEncryptedDNS = true
			}
			continue
		}
		if len(r.IPs) > 0 {
			healthyAnyRecord = true
			if r.Resolver.Protocol == model.ProtoDoH || r.Resolver.Protocol == model.ProtoDoT {
				out.HasWorkingDoHOrDoT = true
				for _, ip := range r.IPs {
					encryptedIPs[ip] = true
				}
			}
		}
	}

	// Also mark blocked encrypted DNS if canary failed as unreachable.
	for _, r := range report.DNSResults {
		if (r.Resolver.Protocol == model.ProtoDoH || r.Resolver.Protocol == model.ProtoDoT) &&
			healthMap[r.Resolver.ID] == model.HealthUnreachable {
			out.HasBlockedEncryptedDNS = true
		}
	}

	// 3. Index direct probes by IP and check direct/proxy reachability.
	directByIP := make(map[string][]model.ProbeResult)
	for _, p := range report.DirectProbes {
		out.DirectAnyTested = true
		directByIP[p.IP] = append(directByIP[p.IP], p)
		if p.Reachable {
			out.DirectAnyWorking = true
		}
	}
	for _, p := range report.ProxyProbes {
		out.ProxyAnyTested = true
		if p.Reachable {
			out.ProxyAnyWorking = true
		}
	}

	// 4. Assess each unique IP in IPPool.
	// Key principle: multiple different IPs that ALL work (e.g., Google/Cloudflare CDN pools) are legitimate, NOT spoofed.
	ipStatusMap := make(map[string]model.IPAssessment)
	workingIPCount := 0
	blockedLegitIPCount := 0

	for _, entry := range report.IPPool {
		ia := assessIP(entry, directByIP[entry.IP], out.DirectAnyWorking, encryptedIPs, dnsOnly)
		out.IPs = append(out.IPs, ia)
		ipStatusMap[entry.IP] = ia
		switch ia.Status {
		case "legitimate_working":
			workingIPCount++
		case "legitimate_blocked":
			blockedLegitIPCount++
		}
	}

	// 5. Assess each DNS resolver on the target query.
	// Aggregate multiple QTypes (e.g. A + AAAA) per resolver ID if present.
	out.Resolvers = assessResolvers(report.DNSResults, healthMap, healthReasonMap, ipStatusMap, healthyAnyRecord, &out)

	// 6. Gather structured DPI & censorship findings.
	out.Findings = collectFindings(report, &out, directByIP)

	// 7. Synthesize final verdict.
	out.Verdict = synthesizeVerdict(report, &out, workingIPCount, blockedLegitIPCount, healthyAnyRecord, dnsOnly)
	return out
}

func evaluateCanaries(results []model.DNSQueryResult, canaries []config.CanaryDomain) (map[string]model.ResolverHealthStatus, map[string]string) {
	health := make(map[string]model.ResolverHealthStatus)
	reasons := make(map[string]string)
	if len(results) == 0 {
		return health, reasons
	}

	expectedMap := make(map[string]map[string]bool)
	for _, c := range canaries {
		if len(c.ExpectedIPs) > 0 {
			m := make(map[string]bool)
			for _, ip := range c.ExpectedIPs {
				m[ip] = true
			}
			expectedMap[strings.ToLower(c.Domain)] = m
		}
	}

	byRes := make(map[string][]model.DNSQueryResult)
	for _, r := range results {
		byRes[r.Resolver.ID] = append(byRes[r.Resolver.ID], r)
	}

	for id, list := range byRes {
		var okCount, errCount, rcodeErrCount int
		var hijackReason, lastErr string
		for _, r := range list {
			if r.Error != "" {
				errCount++
				lastErr = string(r.ErrorKind)
				if lastErr == "" {
					lastErr = r.Error
				}
				continue
			}
			if r.RCode != "NOERROR" || len(r.IPs) == 0 {
				rcodeErrCount++
				lastErr = r.RCode
				continue
			}
			if exp := expectedMap[strings.ToLower(r.Domain)]; len(exp) > 0 {
				matched := false
				for _, ip := range r.IPs {
					if exp[ip] {
						matched = true
						break
					}
				}
				if !matched {
					hijackReason = fmt.Sprintf("canary %s returned unexpected IP(s): %s", r.Domain, strings.Join(r.IPs, ", "))
					continue
				}
			}
			okCount++
		}

		switch {
		case hijackReason != "":
			health[id] = model.HealthHijacked
			reasons[id] = hijackReason
		case okCount > 0:
			health[id] = model.HealthHealthy
		case errCount == len(list):
			health[id] = model.HealthUnreachable
			reasons[id] = "unreachable (" + lastErr + ")"
		default:
			health[id] = model.HealthError
			reasons[id] = "canary failed (" + lastErr + ")"
		}
	}
	return health, reasons
}

func assessIP(entry model.IPPoolEntry, probes []model.ProbeResult, anyDirectWorking bool, encryptedIPs map[string]bool, dnsOnly bool) model.IPAssessment {
	ia := model.IPAssessment{
		IP:          entry.IP,
		ResolverIDs: append([]string(nil), entry.ResolverIDs...),
	}

	if entry.IsBogon {
		ia.Status = "bogon"
		ia.Reason = "sinkhole/non-public IP (" + entry.BogonReason + ")"
		return ia
	}

	if dnsOnly || len(probes) == 0 {
		ia.Status = "untested"
		ia.Reason = "direct probing not executed"
		return ia
	}

	// If any probe for this IP succeeded cleanly -> legitimate working IP (even if distinct CDN pool).
	for _, p := range probes {
		if p.Reachable {
			ia.Status = "legitimate_working"
			if p.TLS.Attempted && p.TLS.CertValid {
				ia.Reason = fmt.Sprintf("valid TLS cert (%s) + HTTP %d", p.TLS.SubjectCN, p.HTTP.StatusCode)
			} else {
				ia.Reason = fmt.Sprintf("HTTP %d OK", p.HTTP.StatusCode)
			}
			return ia
		}
	}

	// Otherwise, all direct probes to this IP failed. Classify the failure stage and determine spoofing vs blocking.
	p := probes[0]
	// Prefer HTTPS probe for classification if multiple schemes were tested.
	for _, cand := range probes {
		if cand.Scheme == "https" {
			p = cand
			break
		}
	}

	inEncrypted := encryptedIPs[entry.IP]

	// Case A: TLS certificate mismatch / untrusted CA (classic ISP blockpage / spoofed IP / MITM)
	if p.TLS.Attempted && p.TLS.HandshakeOK && !p.TLS.CertValid {
		ia.BlockStage = "tls_mitm"
		if anyDirectWorking && !inEncrypted {
			ia.Status = "spoofed"
			ia.Reason = fmt.Sprintf("invalid TLS cert (%s: CN=%q) while other DNS IPs work", p.TLS.CertErrorKind, p.TLS.SubjectCN)
		} else {
			ia.Status = "legitimate_blocked"
			ia.Reason = fmt.Sprintf("TLS cert invalid (%s: CN=%q)", p.TLS.CertErrorKind, p.TLS.SubjectCN)
		}
		return ia
	}

	// Case B: HTTP blockpage or 451
	if p.HTTP.Attempted && (p.HTTP.BlockpageMatched != "" || p.HTTP.StatusCode == 451) {
		ia.BlockStage = "http"
		detail := fmt.Sprintf("HTTP %d", p.HTTP.StatusCode)
		if p.HTTP.BlockpageMatched != "" {
			detail += fmt.Sprintf(" blockpage(%q)", p.HTTP.BlockpageMatched)
		}
		if anyDirectWorking && !inEncrypted {
			ia.Status = "spoofed"
			ia.Reason = detail + " while other DNS IPs work"
		} else {
			ia.Status = "legitimate_blocked"
			ia.Reason = detail
		}
		return ia
	}

	// Case C: Other DNS IPs work cleanly, but this IP (not confirmed by encrypted DNS) failed -> functional DNS spoofing!
	if anyDirectWorking && !inEncrypted {
		ia.Status = "spoofed"
		ia.BlockStage = failureStage(p)
		ia.Reason = fmt.Sprintf("unreachable (%s) while IPs from other DNS resolvers work", describeProbeFailure(p))
		return ia
	}

	// Case D: Legitimate IP blocked by network / DPI.
	ia.Status = "legitimate_blocked"
	ia.BlockStage = failureStage(p)
	ia.Reason = describeProbeFailure(p)
	return ia
}

func assessResolvers(
	results []model.DNSQueryResult,
	healthMap map[string]model.ResolverHealthStatus,
	healthReasonMap map[string]string,
	ipStatusMap map[string]model.IPAssessment,
	healthyAnyRecord bool,
	analysis *model.Analysis,
) []model.ResolverAssessment {
	// Group by resolver ID preserving order.
	var order []string
	grouped := make(map[string][]model.DNSQueryResult)
	for _, r := range results {
		if _, ok := grouped[r.Resolver.ID]; !ok {
			order = append(order, r.Resolver.ID)
		}
		grouped[r.Resolver.ID] = append(grouped[r.Resolver.ID], r)
	}

	var out []model.ResolverAssessment
	for _, id := range order {
		list := grouped[id]
		first := list[0]
		h := healthMap[id]
		if h == "" {
			h = model.HealthSkipped
		}

		ra := model.ResolverAssessment{
			ResolverID:   id,
			Provider:     first.Resolver.Provider,
			Source:       first.Resolver.Source,
			Protocol:     first.Resolver.Protocol,
			Route:        first.Resolver.Route,
			Health:       h,
			HealthReason: healthReasonMap[id],
			RTTMs:        first.RTTMs,
		}

		var allIPs []string
		var allErrors []string
		var rcodes []string
		ipSeen := make(map[string]bool)
		var spoofReasons []string

		for _, r := range list {
			if r.Error != "" {
				allErrors = append(allErrors, string(r.ErrorKind))
				continue
			}
			rcodes = append(rcodes, r.RCode)
			for _, ip := range r.IPs {
				if !ipSeen[ip] {
					ipSeen[ip] = true
					allIPs = append(allIPs, ip)
				}
				if ia, ok := ipStatusMap[ip]; ok {
					if ia.Status == "bogon" || ia.Status == "spoofed" {
						spoofReasons = append(spoofReasons, fmt.Sprintf("%s: %s", ip, ia.Reason))
					}
				}
			}
		}
		ra.ReturnedIPs = allIPs

		switch {
		case len(allErrors) == len(list):
			ra.TargetStatus = "blocked_transport"
			ra.SpoofReason = strings.Join(uniqueStrings(allErrors), ", ")
		case len(spoofReasons) > 0:
			ra.TargetStatus = "spoofed"
			ra.SpoofReason = strings.Join(uniqueStrings(spoofReasons), "; ")
			analysis.HasDNSSpoofing = true
		case h == model.HealthHijacked:
			ra.TargetStatus = "spoofed"
			ra.SpoofReason = "resolver hijacked on canary check: " + ra.HealthReason
			analysis.HasDNSSpoofing = true
		case len(allIPs) == 0 && healthyAnyRecord:
			// Resolver returned NXDOMAIN/REFUSED/empty while other healthy resolvers found records.
			if containsStr(rcodes, "NXDOMAIN") || containsStr(rcodes, "REFUSED") {
				ra.TargetStatus = "spoofed"
				ra.SpoofReason = fmt.Sprintf("returned %s while other resolvers returned valid records", strings.Join(uniqueStrings(rcodes), "/"))
				analysis.HasDNSSpoofing = true
			} else {
				ra.TargetStatus = "empty"
			}
		case len(allIPs) == 0 && containsStr(rcodes, "NXDOMAIN"):
			ra.TargetStatus = "nxdomain"
		case len(allIPs) == 0:
			ra.TargetStatus = "empty"
		default:
			ra.TargetStatus = "ok"
		}

		out = append(out, ra)
	}
	return out
}

func collectFindings(report *model.Report, analysis *model.Analysis, directByIP map[string][]model.ProbeResult) []model.DPIFinding {
	var findings []model.DPIFinding

	// 1. DNS spoofing findings
	var spoofedResolvers []string
	var blockedEncrypted []string
	for _, ra := range analysis.Resolvers {
		if ra.TargetStatus == "spoofed" {
			spoofedResolvers = append(spoofedResolvers, fmt.Sprintf("%s (%s)", ra.ResolverID, ra.SpoofReason))
		}
		if (ra.Protocol == model.ProtoDoH || ra.Protocol == model.ProtoDoT) &&
			(ra.TargetStatus == "blocked_transport" || ra.Health == model.HealthUnreachable) {
			blockedEncrypted = append(blockedEncrypted, ra.ResolverID)
		}
	}
	if len(spoofedResolvers) > 0 {
		findings = append(findings, model.DPIFinding{
			Category: "dns_spoof",
			Severity: "high",
			Summary:  fmt.Sprintf("Обнаружена подмена/фильтрация DNS на %d резолвере(ах)", len(spoofedResolvers)),
			Details:  strings.Join(spoofedResolvers, "; "),
		})
	}
	if len(blockedEncrypted) > 0 {
		findings = append(findings, model.DPIFinding{
			Category: "dns_transport_block",
			Severity: "medium",
			Summary:  fmt.Sprintf("Недоступны %d зашифрованных DNS-серверов (DoH/DoT)", len(blockedEncrypted)),
			Details:  strings.Join(blockedEncrypted, ", "),
		})
	}

	// 2. Network/DPI stage findings on legitimate IPs
	var tcpBlocked, tlsSNI, tlsConfirmedSNI, tlsMITM, httpBlocked, midstream []string
	for _, ia := range analysis.IPs {
		if ia.Status != "legitimate_blocked" {
			continue
		}
		probes := directByIP[ia.IP]
		switch ia.BlockStage {
		case "tcp":
			tcpBlocked = append(tcpBlocked, fmt.Sprintf("%s (%s)", ia.IP, ia.Reason))
		case "tls_sni":
			confirmed := false
			for _, p := range probes {
				if p.SNICheck.Attempted && p.SNICheck.ServerResponded {
					confirmed = true
					break
				}
			}
			if confirmed {
				tlsConfirmedSNI = append(tlsConfirmedSNI, fmt.Sprintf("%s (%s; control SNI ответил)", ia.IP, ia.Reason))
			} else {
				tlsSNI = append(tlsSNI, fmt.Sprintf("%s (%s)", ia.IP, ia.Reason))
			}
		case "tls_mitm":
			tlsMITM = append(tlsMITM, fmt.Sprintf("%s (%s)", ia.IP, ia.Reason))
		case "http":
			httpBlocked = append(httpBlocked, fmt.Sprintf("%s (%s)", ia.IP, ia.Reason))
		case "midstream":
			midstream = append(midstream, fmt.Sprintf("%s (%s)", ia.IP, ia.Reason))
		}
	}

	if len(tcpBlocked) > 0 {
		findings = append(findings, model.DPIFinding{
			Category: "ip_block",
			Severity: "high",
			Summary:  "Блокировка на уровне IP/TCP (не удаётся установить TCP-соединение)",
			Details:  strings.Join(tcpBlocked, "; "),
		})
	}
	if len(tlsConfirmedSNI) > 0 {
		findings = append(findings, model.DPIFinding{
			Category: "tls_sni_dpi",
			Severity: "high",
			Summary:  "Подтверждена DPI-блокировка по TLS SNI (контрольный SNI проходит, целевой режется)",
			Details:  strings.Join(tlsConfirmedSNI, "; "),
		})
	} else if len(tlsSNI) > 0 {
		findings = append(findings, model.DPIFinding{
			Category: "tls_sni_dpi",
			Severity: "high",
			Summary:  "Вероятна DPI-блокировка на этапе TLS Handshake (TCP проходит, TLS обрывается/зависает)",
			Details:  strings.Join(tlsSNI, "; "),
		})
	}
	if len(tlsMITM) > 0 {
		findings = append(findings, model.DPIFinding{
			Category: "tls_mitm",
			Severity: "high",
			Summary:  "Подмена TLS-сертификата / MITM или HTTPS-заглушка провайдера",
			Details:  strings.Join(tlsMITM, "; "),
		})
	}
	if len(httpBlocked) > 0 {
		findings = append(findings, model.DPIFinding{
			Category: "http_block",
			Severity: "high",
			Summary:  "HTTP-блокировка или страница-заглушка провайдера",
			Details:  strings.Join(httpBlocked, "; "),
		})
	}
	if len(midstream) > 0 {
		findings = append(findings, model.DPIFinding{
			Category: "midstream_cut",
			Severity: "high",
			Summary:  "Обрыв соединения при чтении тела ответа (DPI-троттлинг / 16KB cut)",
			Details:  strings.Join(midstream, "; "),
		})
	}

	// 3. Direct vs Proxy status divergence check
	if analysis.DirectAnyTested && analysis.ProxyAnyTested {
		switch {
		case analysis.DirectAnyWorking && !analysis.ProxyAnyWorking:
			findings = append(findings, model.DPIFinding{
				Category: "proxy_mismatch",
				Severity: "medium",
				Summary:  "Сайт открывается напрямую, но не открывается через прокси",
				Details:  describeProxyFailures(report.ProxyProbes),
			})
		case !analysis.DirectAnyWorking && analysis.ProxyAnyWorking:
			findings = append(findings, model.DPIFinding{
				Category: "proxy_mismatch",
				Severity: "high",
				Summary:  "Прямой доступ заблокирован, но через прокси сайт успешно открывается",
				Details:  describeProxySuccess(report.ProxyProbes),
			})
		case analysis.DirectAnyWorking && analysis.ProxyAnyWorking:
			// Check for HTTP status code mismatch (e.g., 403 via proxy vs 200 direct)
			dCode := firstWorkingStatus(report.DirectProbes)
			pCode := firstWorkingStatus(report.ProxyProbes)
			if dCode != 0 && pCode != 0 && dCode/100 != pCode/100 {
				findings = append(findings, model.DPIFinding{
					Category: "proxy_mismatch",
					Severity: "info",
					Summary:  fmt.Sprintf("Разные HTTP-статусы: напрямую %d, через прокси %d", dCode, pCode),
				})
			}
		}
	}

	return findings
}

func synthesizeVerdict(report *model.Report, a *model.Analysis, workingIPs, blockedLegitIPs int, healthyAnyRecord bool, dnsOnly bool) model.Verdict {
	var encNote string
	if a.HasBlockedEncryptedDNS {
		encNote = "Внимание: часть зашифрованных DNS-серверов (DoH/DoT) недоступна в текущей сети."
	}

	// 1. No DNS records anywhere
	if !healthyAnyRecord && len(report.IPPool) == 0 {
		return model.Verdict{
			Code:             model.VerdictNoDNSRecords,
			ExitCode:         model.VerdictNoDNSRecords.ExitCode(),
			Title:            "Никаких записей DNS нет",
			Summary:          fmt.Sprintf("Ни один доступный DNS-сервер не вернул записей для %s (вероятно NXDOMAIN или домен не существует).", report.Target.Host),
			EncryptedDNSNote: encNote,
			Recommendations:  []string{"Проверьте корректность имени домена.", "Если домен должен существовать, проверьте доступность DoH/DoT и системного прокси."},
		}
	}

	// 2. DNS-only mode
	if dnsOnly || (!a.DirectAnyTested && !a.ProxyAnyTested) {
		title := "Сбор DNS завершён (сетевое зондирование отключено)"
		summary := fmt.Sprintf("Получено %d уникальных IP для %s.", len(report.IPPool), report.Target.Host)
		if a.HasDNSSpoofing {
			title = "Обнаружены признаки подмены DNS (режим --dns-only)"
			summary += " Часть резолверов вернула bogon/sinkhole IP или NXDOMAIN при наличии валидных записей на других серверах."
		}
		return model.Verdict{
			Code:             model.VerdictDNSOnly,
			ExitCode:         model.VerdictDNSOnly.ExitCode(),
			Title:            title,
			Summary:          summary,
			EncryptedDNSNote: encNote,
		}
	}

	// Check if spoofing affected plain/local DNS while encrypted DNS (DoH/DoT) gave working IPs.
	plainOrLocalSpoofed := false
	dohOrDotGaveWorkingIP := false
	for _, ra := range a.Resolvers {
		if ra.TargetStatus == "spoofed" && (ra.Protocol == model.ProtoPlain || ra.Source == model.SourceSystem || ra.Source == model.SourceDHCP) {
			plainOrLocalSpoofed = true
		}
		if (ra.Protocol == model.ProtoDoH || ra.Protocol == model.ProtoDoT) && ra.TargetStatus == "ok" {
			for _, ip := range ra.ReturnedIPs {
				for _, ia := range a.IPs {
					if ia.IP == ip && ia.Status == "legitimate_working" {
						dohOrDotGaveWorkingIP = true
					}
				}
			}
		}
	}

	// 3. DNS spoofed on plain/system/DHCP, but DoH/DoT works directly!
	if a.HasDNSSpoofing && plainOrLocalSpoofed && dohOrDotGaveWorkingIP && a.DirectAnyWorking {
		return model.Verdict{
			Code:             model.VerdictDNSSpoofedDoHWorks,
			ExitCode:         model.VerdictDNSSpoofedDoHWorks.ExitCode(),
			Title:            "DNS подменяется через чистый/локальный DNS, но сайт работает через DoH/DoT",
			Summary:          fmt.Sprintf("Локальный или чистый DNS (UDP/TCP 53) возвращает подменённый/нерабочий ответ для %s, однако IP-адреса из DoH/DoT успешно открываются напрямую.", report.Target.Host),
			EncryptedDNSNote: encNote,
			Recommendations:  []string{"Включите DoH или DoT в системе/браузере/роутере — этого достаточно для обхода данной блокировки."},
		}
	}

	// 4. Direct works, Proxy fails
	if a.DirectAnyWorking && a.ProxyAnyTested && !a.ProxyAnyWorking {
		return model.Verdict{
			Code:             model.VerdictDirectOKProxyFail,
			ExitCode:         model.VerdictDirectOKProxyFail.ExitCode(),
			Title:            "Сайт открывается напрямую, но не открывается через прокси",
			Summary:          fmt.Sprintf("Прямой доступ к %s работает без проблем, но запрос через системный/указанный прокси завершился ошибкой или блокировкой.", report.Target.URL),
			EncryptedDNSNote: encNote,
			Recommendations:  []string{"Добавьте домен в исключения прокси (direct/bypass rule) или проверьте работу самого прокси-сервера."},
		}
	}

	// 5. Direct fails, Proxy works
	if !a.DirectAnyWorking && a.ProxyAnyTested && a.ProxyAnyWorking {
		stage := primaryBlockSummary(a.Findings)
		if a.HasDNSSpoofing {
			return model.Verdict{
				Code:             model.VerdictDNSSpoofedAndBlocked,
				ExitCode:         model.VerdictDNSSpoofedAndBlocked.ExitCode(),
				Title:            "Подмена DNS + блокировка прямого доступа (работает через прокси)",
				Summary:          fmt.Sprintf("Обнаружена подмена DNS и сетевая блокировка прямого доступа (%s), но через прокси %s открывается успешно.", stage, report.Target.URL),
				EncryptedDNSNote: encNote,
				Recommendations:  []string{"Используйте прокси/VPN для доступа к этому ресурсу — одного DoH/DoT недостаточно."},
			}
		}
		return model.Verdict{
			Code:             model.VerdictDirectBlockedProxyOK,
			ExitCode:         model.VerdictDirectBlockedProxyOK.ExitCode(),
			Title:            "Прямой доступ заблокирован, но сайт работает через прокси",
			Summary:          fmt.Sprintf("DNS-записи получены, но прямое соединение к %s блокируется (%s). Через прокси ресурс доступен.", report.Target.URL, stage),
			EncryptedDNSNote: encNote,
			Recommendations:  []string{"Направьте трафик к этому домену через прокси/VPN."},
		}
	}

	// 6. Neither direct nor proxy works (or proxy not configured), but DNS records exist
	if !a.DirectAnyWorking && (!a.ProxyAnyTested || !a.ProxyAnyWorking) {
		stage := primaryBlockSummary(a.Findings)
		if a.HasDNSSpoofing {
			return model.Verdict{
				Code:             model.VerdictDNSSpoofedAndBlocked,
				ExitCode:         model.VerdictDNSSpoofedAndBlocked.ExitCode(),
				Title:            "DNS подменяется, и сайт не открывается",
				Summary:          fmt.Sprintf("Обнаружена подмена DNS, а прямые попытки доступа к %s не проходят (%s).", report.Target.URL, stage),
				EncryptedDNSNote: encNote,
				Recommendations:  []string{"Проверьте доступ через рабочий прокси (--proxy) и используйте зашифрованный DNS."},
			}
		}
		return model.Verdict{
			Code:             model.VerdictDNSOKUnreachable,
			ExitCode:         model.VerdictDNSOKUnreachable.ExitCode(),
			Title:            "Записи DNS есть, но сайт вообще не открывается",
			Summary:          fmt.Sprintf("Резолверы вернули IP для %s, но сервис недоступен (%s).", report.Target.URL, stage),
			EncryptedDNSNote: encNote,
			Recommendations:  []string{"Попробуйте проверить ресурс через прокси (--proxy), чтобы отличить локальную блокировку от падения самого сервера."},
		}
	}

	// 7. Partial access: some legitimate IPs work, some legitimate IPs are blocked
	if workingIPs > 0 && blockedLegitIPs > 0 {
		return model.Verdict{
			Code:             model.VerdictPartialAccess,
			ExitCode:         model.VerdictPartialAccess.ExitCode(),
			Title:            "Частичная доступность (часть IP работает, часть заблокирована)",
			Summary:          fmt.Sprintf("Для %s работают %d IP, но %d других легитимных IP не проходят проверку (%s).", report.Target.URL, workingIPs, blockedLegitIPs, primaryBlockSummary(a.Findings)),
			EncryptedDNSNote: encNote,
		}
	}

	// 8. Freely accessible!
	extra := ""
	if a.ProxyAnyTested && a.ProxyAnyWorking {
		extra = " Доступ подтверждён как напрямую, так и через прокси."
	}
	return model.Verdict{
		Code:             model.VerdictFree,
		ExitCode:         model.VerdictFree.ExitCode(),
		Title:            "Сайт доступен свободно",
		Summary:          fmt.Sprintf("Подмены DNS и сетевых блокировок для %s не обнаружено.%s", report.Target.URL, extra),
		EncryptedDNSNote: encNote,
	}
}

func failureStage(p model.ProbeResult) string {
	if !p.TCP.OK {
		return "tcp"
	}
	if p.TLS.Attempted && !p.TLS.HandshakeOK {
		return "tls_sni"
	}
	if p.TLS.Attempted && !p.TLS.CertValid {
		return "tls_mitm"
	}
	if p.HTTP.BodyReadErr != "" {
		return "midstream"
	}
	return "http"
}

func describeProbeFailure(p model.ProbeResult) string {
	if !p.TCP.OK {
		return fmt.Sprintf("TCP %s", nonEmpty(string(p.TCP.ErrorKind), p.TCP.Error))
	}
	if p.TLS.Attempted && !p.TLS.HandshakeOK {
		return fmt.Sprintf("TLS %s", nonEmpty(string(p.TLS.ErrorKind), p.TLS.Error))
	}
	if p.TLS.Attempted && !p.TLS.CertValid {
		return fmt.Sprintf("TLS cert %s (CN=%q)", p.TLS.CertErrorKind, p.TLS.SubjectCN)
	}
	if p.HTTP.BlockpageMatched != "" {
		return fmt.Sprintf("HTTP %d blockpage (%s)", p.HTTP.StatusCode, p.HTTP.BlockpageMatched)
	}
	if p.HTTP.BodyReadErr != "" {
		return fmt.Sprintf("body read %s after %dB", p.HTTP.BodyReadErrKind, p.HTTP.BytesRead)
	}
	if p.HTTP.Error != "" {
		return fmt.Sprintf("HTTP %s", nonEmpty(string(p.HTTP.ErrorKind), p.HTTP.Error))
	}
	return fmt.Sprintf("HTTP %d", p.HTTP.StatusCode)
}

func describeProxyFailures(probes []model.ProbeResult) string {
	var parts []string
	for _, p := range probes {
		if !p.Reachable {
			parts = append(parts, fmt.Sprintf("%s (%s): %s", p.Scheme, p.ProxyURL, describeProbeFailure(p)))
		}
	}
	return strings.Join(parts, "; ")
}

func describeProxySuccess(probes []model.ProbeResult) string {
	var parts []string
	for _, p := range probes {
		if p.Reachable {
			parts = append(parts, fmt.Sprintf("%s via %s -> HTTP %d (%dms)", p.Scheme, p.ProxyURL, p.HTTP.StatusCode, p.TotalMs))
		}
	}
	return strings.Join(parts, "; ")
}

func firstWorkingStatus(probes []model.ProbeResult) int {
	for _, p := range probes {
		if p.Reachable && p.HTTP.StatusCode > 0 {
			return p.HTTP.StatusCode
		}
	}
	return 0
}

func primaryBlockSummary(findings []model.DPIFinding) string {
	var labels []string
	for _, f := range findings {
		switch f.Category {
		case "tls_sni_dpi":
			labels = append(labels, "DPI на этапе TLS/SNI")
		case "ip_block":
			labels = append(labels, "блокировка по IP/TCP")
		case "tls_mitm":
			labels = append(labels, "подмена TLS-сертификата / MITM")
		case "http_block":
			labels = append(labels, "HTTP-блокировка / заглушка")
		case "midstream_cut":
			labels = append(labels, "обрыв при передаче тела (DPI cut)")
		}
	}
	if len(labels) == 0 {
		return "сетевая ошибка"
	}
	return strings.Join(uniqueStrings(labels), ", ")
}

func uniqueStrings(in []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

func nonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/outbound"
	"github.com/Autumn-27/artex/sandbox"
)

func envInt(name string, def int) int {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func main() {
	taskID := strings.TrimSpace(os.Getenv("ARTEX_TASK_ID"))
	domains := sandbox.ParseCSV(os.Getenv("ARTEX_SCOPE_DOMAINS"))
	cidrs := sandbox.ParseCSV(os.Getenv("ARTEX_SCOPE_CIDRS"))
	httpPort := envInt("ARTEX_PROXY_PORT", sandbox.DefaultProxyPort)
	socksPort := envInt("ARTEX_SOCKS_PORT", sandbox.DefaultSocksPort)
	logPath := strings.TrimSpace(os.Getenv("ARTEX_EGRESS_LOG_PATH"))
	if logPath == "" && taskID != "" {
		logPath = fmt.Sprintf("/app/data/tasks/%s/egress.jsonl", taskID)
	}

	logger := sandbox.NewEgressLogger(taskID, logPath, os.Stdout)
	defer logger.Close()

	policy, err := sandbox.NewEgressPolicy(taskID, domains, cidrs, logger)
	if err != nil {
		log.Fatalf("[egress-proxy] invalid scope policy: %v", err)
	}
	proxy := sandbox.NewEgressProxy(policy)
	proxy.UserAgent = strings.TrimSpace(os.Getenv("ARTEX_EGRESS_USER_AGENT"))
	proxy.ReadyFile = strings.TrimSpace(os.Getenv("ARTEX_EGRESS_READY_FILE"))
	if raw := strings.TrimSpace(os.Getenv("ARTEX_EGRESS_UPSTREAMS")); raw != "" {
		// Sticky egress: a WAF clearance (cf_clearance/Turnstile) is bound to the
		// source IP, so keep one upstream for longer by default (10 min); a
		// target 403/429/503 still rotates immediately via noteBlock.
		ttl := envInt("ARTEX_EGRESS_STICKY_SECONDS", 600)
		if ttl <= 0 {
			ttl = envInt("ARTEX_EGRESS_ROTATE_SECONDS", 120)
		}
		pool, perr := outbound.New(raw, time.Duration(ttl)*time.Second)
		if perr != nil {
			log.Fatalf("[egress-proxy] invalid ARTEX_EGRESS_UPSTREAMS: %v", perr)
		}
		proxy.SetUpstreams(pool)
		log.Printf("[egress-proxy] rotating across %d upstream proxies (sticky %ds)", pool.Len(), ttl)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	httpAddr := fmt.Sprintf(":%d", httpPort)
	socksAddr := fmt.Sprintf(":%d", socksPort)
	log.Printf("[egress-proxy] task=%s http=%s socks5=%s domains=%d cidrs=%d", taskID, httpAddr, socksAddr, len(domains), len(cidrs))
	if dnsAddr := strings.TrimSpace(os.Getenv("ARTEX_DNS_LISTEN")); dnsAddr != "" {
		dnsSrv := &sandbox.DNSServer{Policy: policy}
		go func() {
			if derr := dnsSrv.ServeDNS(ctx, dnsAddr); derr != nil && ctx.Err() == nil {
				log.Printf("[egress-proxy] dns server on %s stopped: %v", dnsAddr, derr)
			}
		}()
		log.Printf("[egress-proxy] dns=%s (policy-enforcing resolver for the task network)", dnsAddr)
	}
	if err := proxy.ListenAndServe(ctx, httpAddr, socksAddr); err != nil {
		log.Fatalf("[egress-proxy] failed: %v", err)
	}
}

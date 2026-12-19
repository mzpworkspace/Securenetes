package main

import (
	"fmt"
	"github.com/mzpworkspace/securenetes/pkg/agent"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/internal/billing"
	"github.com/mzpworkspace/securenetes/pkg/license"
)

const billingUsage = `securenetes billing: the vendor-side tool (your server, never a customer's cluster)

  securenetes billing keygen                         new licence signing key pair
  securenetes billing pubkey                         the public key to build into customer binaries (safe to share)
  securenetes billing serve [--host H --port P]      billing API + /pay page (put TLS in front)
  securenetes billing tenant-create NAME EMAIL [--type T] [--ref SHARE_CODE]   (the sharer earns +50% / +15 days)
  securenetes billing referral TENANT               a company's share code and what sharing earned it
  securenetes billing record-payment TENANT PLAN CYCLE AMOUNT_PAISE REFERENCE
  securenetes billing revoke TENANT --reason R
  securenetes billing license TENANT                 print a fresh licence
  securenetes billing upi-pending                    UPI orders a customer says they paid (check your bank)
  securenetes billing upi-confirm ORDER UTR          you saw the money: unlock that order
  securenetes billing invoices --month 2026-12       every tax invoice and credit note of a month, as CSV (GSTR-1)

Environment (server only; never commit these):
  SN_DB                      SQLite file (default securenetes-billing.db)
  SN_SIGNING_KEY, SN_SIGNING_KID   licence signing key from keygen
  SN_ADMIN_TOKEN             admin API token, 32+ chars
  SN_PUBLIC_URL              https://your-billing-host (Stripe / PayPal send buyers back here)
  SN_ENABLE_TEST_PLAN=1      sell the hidden ₹1 / $1 one-day test plan
  SN_LAUNCH_UNTIL=2027-01-08 launch offer: every sign-up until the end of that day (IST) gets a free month of Pro
  SN_UPI_VPA, SN_UPI_NAME    direct UPI to your own UPI ID (you confirm each payment)
  RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET, RAZORPAY_WEBHOOK_SECRET
  STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET
  PAYPAL_CLIENT_ID, PAYPAL_CLIENT_SECRET, PAYPAL_WEBHOOK_ID, PAYPAL_LIVE=1 (unset = sandbox)
  SN_GST_GSTIN, SN_GST_NAME, SN_GST_ADDRESS   issue a GST tax invoice (SAC 997331, prices include 18%) for every
  SN_GST_LEGAL, SN_GST_PHONE, SN_GST_EMAIL    payment, and a credit note for every refund
  SN_GST_PREFIX (default SN), SN_GST_LUT      invoice number prefix; LUT ARN: exports zero-rated without IGST`

func need(name string) (string, error) {
	if v := os.Getenv(name); v != "" {
		return v, nil
	}
	return "", refuse("set "+name+" (see `securenetes billing help`).", name+" is missing.")
}

func billingService() (*billing.Service, error) {
	key, err := need("SN_SIGNING_KEY")
	if err != nil {
		return nil, err
	}
	kid, err := need("SN_SIGNING_KID")
	if err != nil {
		return nil, err
	}
	signer, err := license.NewSigner(key, kid)
	if err != nil {
		return nil, refuse("run `securenetes billing keygen` and set its output.", err.Error())
	}
	opts := billing.Options{PublicURL: os.Getenv("SN_PUBLIC_URL"), TestPlan: os.Getenv("SN_ENABLE_TEST_PLAN") == "1"}
	if v := os.Getenv("SN_LAUNCH_UNTIL"); v != "" {
		until, err := launchUntil(v)
		if err != nil {
			return nil, refuse("set SN_LAUNCH_UNTIL to the last day of the launch, like 2027-01-08 (or an RFC 3339 time).", err.Error())
		}
		opts.Launch = until
	}
	if addr := os.Getenv("SN_SMTP_ADDR"); addr != "" {
		m, err := billing.NewSMTP(addr, os.Getenv("SN_SMTP_USER"), os.Getenv("SN_SMTP_PASS"), os.Getenv("SN_SMTP_FROM"))
		if err != nil {
			return nil, refuse("set SN_SMTP_ADDR (host:587), SN_SMTP_FROM, and SN_SMTP_USER with SN_SMTP_PASS, for sign-in "+
				"codes by email (Amazon SES SMTP works).", err.Error())
		}
		opts.Mail = m
	}
	if id := os.Getenv("RAZORPAY_KEY_ID"); id != "" {
		rp, err := billing.NewRazorpay(id, os.Getenv("RAZORPAY_KEY_SECRET"), os.Getenv("RAZORPAY_WEBHOOK_SECRET"))
		if err != nil {
			return nil, refuse("set RAZORPAY_KEY_SECRET and RAZORPAY_WEBHOOK_SECRET too.", err.Error())
		}
		opts.Providers = append(opts.Providers, rp)
	}
	if k := os.Getenv("STRIPE_SECRET_KEY"); k != "" {
		st, err := billing.NewStripe(k, os.Getenv("STRIPE_WEBHOOK_SECRET"))
		if err != nil {
			return nil, refuse("set STRIPE_SECRET_KEY (sk_...) and STRIPE_WEBHOOK_SECRET (whsec_...).", err.Error())
		}
		opts.Providers = append(opts.Providers, st)
	}
	if id := os.Getenv("PAYPAL_CLIENT_ID"); id != "" {
		pp, err := billing.NewPayPal(id, os.Getenv("PAYPAL_CLIENT_SECRET"), os.Getenv("PAYPAL_WEBHOOK_ID"), os.Getenv("PAYPAL_LIVE") == "1")
		if err != nil {
			return nil, refuse("set PAYPAL_CLIENT_SECRET and PAYPAL_WEBHOOK_ID too.", err.Error())
		}
		opts.Providers = append(opts.Providers, pp)
	}
	ai, err := aiGateway()
	if err != nil {
		return nil, err
	}
	opts.AI = ai
	if vpa := os.Getenv("SN_UPI_VPA"); vpa != "" {
		name := os.Getenv("SN_UPI_NAME")
		if name == "" {
			name = "Securenetes"
		}
		opts.UPI = &billing.UPI{VPA: vpa, Payee: name}
	}
	if g := os.Getenv("SN_GST_GSTIN"); g != "" {
		prefix := os.Getenv("SN_GST_PREFIX")
		if prefix == "" {
			prefix = "SN"
		}
		opts.Seller = &billing.Seller{GSTIN: strings.ToUpper(strings.TrimSpace(g)), Name: os.Getenv("SN_GST_NAME"),
			Legal: os.Getenv("SN_GST_LEGAL"), Address: os.Getenv("SN_GST_ADDRESS"), Phone: os.Getenv("SN_GST_PHONE"),
			Email: os.Getenv("SN_GST_EMAIL"), Prefix: prefix, LUT: os.Getenv("SN_GST_LUT")}
	}
	db := os.Getenv("SN_DB")
	if db == "" {
		db = "securenetes-billing.db"
	}
	svc, err := billing.Open(db, signer, opts)
	if err != nil {
		return nil, refuse("fix the billing configuration (see `securenetes billing help`).", err.Error())
	}
	return svc, nil
}

func who() string {
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	return "cli"
}

func cmdBilling(c *ctx, args []string) (int, error) {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(c.stdout, billingUsage)
		return exitOK, nil
	}
	sub, rest := args[0], args[1:]
	if sub == "keygen" {
		priv, pub, err := license.GenerateKeypair()
		if err != nil {
			return 0, err
		}
		kid := time.Now().UTC().Format("sn-2006-01")
		fmt.Fprintln(c.stdout, "# 1. Server-only values (keep out of git, put them in your secret manager):")
		fmt.Fprintf(c.stdout, "SN_SIGNING_KID=%s\nSN_SIGNING_KEY=%s\n\n", kid, priv)
		fmt.Fprintln(c.stdout, "# 2. Build the binary your customers use with this public key (no code change):")
		fmt.Fprintf(c.stdout, "go build -ldflags \"-X %s.BuildKID=%s -X %s.BuildPublicKey=%s\" ./cmd/securenetes\n",
			"github.com/mzpworkspace/securenetes/pkg/license", kid, "github.com/mzpworkspace/securenetes/pkg/license", pub)
		fmt.Fprintln(c.stdout, "#    (or paste it into PublicKeys in pkg/license/license.go)")
		return exitOK, nil
	}
	if sub == "pubkey" { // the public half of the server's signing key: safe to share, goes into every customer build
		key, err := need("SN_SIGNING_KEY")
		if err != nil {
			return 0, err
		}
		kid, err := need("SN_SIGNING_KID")
		if err != nil {
			return 0, err
		}
		signer, err := license.NewSigner(key, kid)
		if err != nil {
			return 0, refuse("check SN_SIGNING_KEY (from `securenetes billing keygen`).", err.Error())
		}
		fmt.Fprintln(c.stdout, "# Public key: safe to share. Put this line in PublicKeys in pkg/license/license.go:")
		fmt.Fprintf(c.stdout, "\t%q: %q,\n", kid, signer.PublicKey())
		if _, trusted := license.PublicKeys[kid]; !trusted {
			fmt.Fprintln(c.stdout, "# This build does not trust it yet: licences it signs will be refused until it does.")
		}
		return exitOK, nil
	}
	svc, err := billingService()
	if err != nil {
		return 0, err
	}
	defer svc.Close()
	fail := func(err error) (int, error) {
		fmt.Fprintf(c.stderr, "error: %v\n", err)
		return exitFail, nil
	}
	switch sub {
	case "serve":
		o, err := parse(spec{strs: map[string]string{"host": "127.0.0.1", "port": "8080"}}, rest, nil)
		if err != nil {
			return 0, err
		}
		admin, err := need("SN_ADMIN_TOKEN")
		if err != nil {
			return 0, err
		}
		h, err := billing.Handler(svc, admin)
		if err != nil {
			return fail(err)
		}
		addr := o.str("host") + ":" + o.str("port")
		fmt.Fprintf(c.stdout, "Securenetes billing on http://%s (put TLS in front)\n", addr)
		srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
			WriteTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second}
		return fail(srv.ListenAndServe())
	case "tenant-create":
		o, err := parse(spec{strs: map[string]string{"type": "", "ref": ""}, minPos: 2,
			usage: "tenant-create NAME EMAIL [--type T] [--ref SHARE_CODE]"}, rest, nil)
		if err != nil {
			return 0, err
		}
		t, key, err := svc.CreateTenantReferred(o.pos[0], o.pos[1], o.str("type"), o.str("ref"))
		if err != nil {
			return fail(err)
		}
		jsonOut(c.stdout, map[string]any{"tenant": t, "api_key": key})
		fmt.Fprintln(c.stderr, "Give the API key to the customer now; it is not stored and cannot be shown again.")
	case "record-payment":
		o, err := parse(spec{minPos: 5, usage: "record-payment TENANT PLAN CYCLE AMOUNT_PAISE REFERENCE"}, rest, nil)
		if err != nil {
			return 0, err
		}
		amt, err := strconv.ParseInt(o.pos[3], 10, 64)
		if err != nil {
			return 0, usageErr("AMOUNT_PAISE must be a whole number")
		}
		a, err := svc.RecordManualPayment(o.pos[0], o.pos[1], o.pos[2], amt, o.pos[4], who())
		if err != nil {
			return fail(err)
		}
		jsonOut(c.stdout, a)
	case "revoke":
		o, err := parse(spec{strs: map[string]string{"reason": ""}, minPos: 1, usage: "revoke TENANT --reason R"}, rest, nil)
		if err != nil {
			return 0, err
		}
		if o.str("reason") == "" {
			return 0, usageErr("--reason is required")
		}
		t, err := svc.Revoke(o.pos[0], o.str("reason"), who())
		if err != nil {
			return fail(err)
		}
		jsonOut(c.stdout, t)
	case "license":
		o, err := parse(spec{minPos: 1, usage: "license TENANT"}, rest, nil)
		if err != nil {
			return 0, err
		}
		tok, err := svc.IssueLicense(o.pos[0])
		if err != nil {
			return fail(err)
		}
		if tok == nil {
			return fail(fmt.Errorf("tenant has no active paid plan"))
		}
		fmt.Fprintln(c.stdout, *tok)
	case "referral":
		o, err := parse(spec{minPos: 1, usage: "referral TENANT"}, rest, nil)
		if err != nil {
			return 0, err
		}
		r, err := svc.ReferralOf(o.pos[0])
		if err != nil {
			return fail(err)
		}
		jsonOut(c.stdout, r)
	case "upi-pending":
		l, err := svc.PendingUPI()
		if err != nil {
			return fail(err)
		}
		if len(l) == 0 {
			fmt.Fprintln(c.stdout, "No UPI payment is waiting for confirmation.")
			break
		}
		fmt.Fprintln(c.stdout, "SOLUTION: open your bank / UPI app, find each UTR below with the same amount, then run")
		fmt.Fprintln(c.stdout, "`securenetes billing upi-confirm ORDER UTR`. Never confirm a UTR you cannot see in the bank.")
		for _, p := range l {
			fmt.Fprintf(c.stdout, "  %s  ₹%s  UTR %s  %s/%s  %s  (%s)\n", p.OrderID, p.Amount, p.UTR, p.Plan, p.Cycle, p.Tenant,
				time.Unix(p.Claimed, 0).Format("2006-01-02 15:04"))
		}
	case "upi-confirm":
		o, err := parse(spec{minPos: 2, usage: "upi-confirm ORDER UTR"}, rest, nil)
		if err != nil {
			return 0, err
		}
		a, err := svc.ConfirmUPI(o.pos[0], o.pos[1], who())
		if err != nil {
			return fail(err)
		}
		jsonOut(c.stdout, a)
	case "invoices":
		o, err := parse(spec{strs: map[string]string{"month": ""}, usage: "invoices --month YYYY-MM"}, rest, nil)
		if err != nil {
			return 0, err
		}
		m, err := time.ParseInLocation("2006-01", o.str("month"), time.FixedZone("IST", 19800))
		if err != nil {
			return 0, usageErr("--month takes a month such as 2026-12")
		}
		invs, err := svc.InvoicesBetween(m.Unix(), m.AddDate(0, 1, 0).Unix())
		if err != nil {
			return fail(err)
		}
		b, err := billing.InvoicesCSV(invs)
		if err != nil {
			return fail(err)
		}
		_, _ = c.stdout.Write(b)
	default:
		return 0, usageErr("unknown billing command " + sub)
	}
	return exitOK, nil
}

// aiGateway turns on Securenetes AI when this server has a model key (Anthropic or Amazon Bedrock). Prices are in
// US dollars per million tokens: Opus 5.5's $4 / $20 by default; a different model must set its own prices, so a
// budget is never counted at the wrong rate.
func aiGateway() (*billing.AI, error) {
	up, ok := agent.UpstreamFromEnv()
	if !ok {
		return nil, nil
	}
	in, out := os.Getenv("SN_AI_USD_PER_MTOK_IN"), os.Getenv("SN_AI_USD_PER_MTOK_OUT")
	opus := strings.Contains(up.Model, "claude-opus-5-5")
	if in == "" && out == "" && opus {
		in, out = "4", "20"
	}
	pi, err1 := strconv.ParseFloat(in, 64)
	po, err2 := strconv.ParseFloat(out, 64)
	if err1 != nil || err2 != nil || pi <= 0 || po <= 0 {
		return nil, refuse("set SN_AI_USD_PER_MTOK_IN and SN_AI_USD_PER_MTOK_OUT (US dollars per million tokens) for "+
			up.Model+", or leave the model at Claude Opus 5.5.", "AI prices are not set")
	}
	return &billing.AI{Upstream: up, Model: up.Model, InPerM: pi, OutPerM: po}, nil
}

// launchUntil reads SN_LAUNCH_UNTIL: a day (the launch runs to its end, India time) or an exact RFC 3339 time.
func launchUntil(v string) (int64, error) {
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t.Unix(), nil
	}
	d, err := time.ParseInLocation("2006-01-02", v, time.FixedZone("IST", 19800))
	if err != nil {
		return 0, fmt.Errorf("%q is neither a day (2027-01-08) nor an RFC 3339 time", v)
	}
	return d.AddDate(0, 0, 1).Unix(), nil
}

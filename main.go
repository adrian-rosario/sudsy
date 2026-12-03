// sudsy — a read-only AWS account hygiene & cost scanner.
//
// Flags up idle/wasteful resources, security gaps, and a couple of informational
// facts, using the AWS SDK for Go v2. All calls are read-only (Describe/List/Get).
//
//	go build -o sudsy .
//	./sudsy --profile personal --region us-east-1 --days 90 --markdown report.md
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/costexplorer"
	cetypes "github.com/aws/aws-sdk-go-v2/service/costexplorer/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	r53types "github.com/aws/aws-sdk-go-v2/service/route53/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
)

// ---- config (set from flags) ----
var maxAgeDays int

// ---- result types ----
type Finding struct {
	Resource string
	Detail   string
	Note     string // rough cost / severity tag
}

type Section struct {
	Title    string
	Category string // "waste", "security", or "info"
	Findings []Finding
	Empty    string // message when there are no findings
	Err      error
}

type checkFunc func(context.Context, aws.Config) Section

func main() {
	profile := flag.String("profile", "", "AWS shared config profile (empty = default)")
	region := flag.String("region", "us-east-1", "AWS region to scan")
	days := flag.Int("days", 90, "age threshold in days (old snapshots, access keys)")
	mdPath := flag.String("markdown", "", "optional path to write a Markdown report")
	flag.Parse()
	maxAgeDays = *days

	ctx := context.Background()
	opts := []func(*config.LoadOptions) error{config.WithRegion(*region)}
	if *profile != "" {
		opts = append(opts, config.WithSharedConfigProfile(*profile))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		fmt.Fprintln(os.Stderr, "could not load AWS config:", err)
		os.Exit(1)
	}

	// Identity header
	acct, arn := "(unknown)", ""
	if id, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{}); err == nil {
		acct = aws.ToString(id.Account)
		arn = aws.ToString(id.Arn)
	}

	checks := []checkFunc{
		checkUnattachedEBS,
		checkUnassociatedEIPs,
		checkNatGateways,
		checkAvailableENIs,
		checkStoppedInstances,
		checkOldSnapshots,
		checkUnusedSecurityGroups,
		checkS3Hygiene,
		checkLogRetention,
		checkIAMHygiene,
		checkRoute53Email,
		checkActualSpend,
	}

	results := make([]Section, len(checks))
	var wg sync.WaitGroup
	for i, c := range checks {
		wg.Add(1)
		go func(i int, c checkFunc) {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					results[i] = Section{Title: "panic", Err: fmt.Errorf("%v", r)}
				}
			}()
			results[i] = c(ctx, cfg)
		}(i, c)
	}
	wg.Wait()

	printReport(os.Stdout, acct, arn, *region, results, false)

	if *mdPath != "" {
		f, err := os.Create(*mdPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "could not write markdown:", err)
		} else {
			defer f.Close()
			printReport(f, acct, arn, *region, results, true)
			fmt.Println("\nMarkdown report written to", *mdPath)
		}
	}
}

// ---------------- checks ----------------

func checkUnattachedEBS(ctx context.Context, cfg aws.Config) Section {
	s := Section{Title: "Unattached EBS volumes", Category: "waste", Empty: "none — no orphaned volumes"}
	cl := ec2.NewFromConfig(cfg)
	p := ec2.NewDescribeVolumesPaginator(cl, &ec2.DescribeVolumesInput{
		Filters: []ec2types.Filter{{Name: aws.String("status"), Values: []string{"available"}}},
	})
	for p.HasMorePages() {
		out, err := p.NextPage(ctx)
		if err != nil {
			s.Err = err
			return s
		}
		for _, v := range out.Volumes {
			gb := aws.ToInt32(v.Size)
			s.Findings = append(s.Findings, Finding{
				Resource: aws.ToString(v.VolumeId),
				Detail:   fmt.Sprintf("%d GiB %s in %s", gb, v.VolumeType, aws.ToString(v.AvailabilityZone)),
				Note:     fmt.Sprintf("~$%.2f/mo", float64(gb)*0.08),
			})
		}
	}
	return s
}

func checkUnassociatedEIPs(ctx context.Context, cfg aws.Config) Section {
	s := Section{Title: "Unassociated Elastic IPs", Category: "waste", Empty: "none — all EIPs in use"}
	cl := ec2.NewFromConfig(cfg)
	out, err := cl.DescribeAddresses(ctx, &ec2.DescribeAddressesInput{})
	if err != nil {
		s.Err = err
		return s
	}
	for _, a := range out.Addresses {
		if a.AssociationId == nil {
			s.Findings = append(s.Findings, Finding{
				Resource: aws.ToString(a.PublicIp),
				Detail:   "allocation " + aws.ToString(a.AllocationId) + " — not associated",
				Note:     "~$3.60/mo",
			})
		}
	}
	return s
}

func checkNatGateways(ctx context.Context, cfg aws.Config) Section {
	s := Section{Title: "NAT gateways (always billed)", Category: "waste", Empty: "none"}
	cl := ec2.NewFromConfig(cfg)
	p := ec2.NewDescribeNatGatewaysPaginator(cl, &ec2.DescribeNatGatewaysInput{})
	for p.HasMorePages() {
		out, err := p.NextPage(ctx)
		if err != nil {
			s.Err = err
			return s
		}
		for _, n := range out.NatGateways {
			if n.State == ec2types.NatGatewayStateAvailable {
				s.Findings = append(s.Findings, Finding{
					Resource: aws.ToString(n.NatGatewayId),
					Detail:   "vpc " + aws.ToString(n.VpcId),
					Note:     "~$32/mo + data",
				})
			}
		}
	}
	return s
}

func checkAvailableENIs(ctx context.Context, cfg aws.Config) Section {
	s := Section{Title: "Unattached network interfaces (ENIs)", Category: "waste", Empty: "none"}
	cl := ec2.NewFromConfig(cfg)
	p := ec2.NewDescribeNetworkInterfacesPaginator(cl, &ec2.DescribeNetworkInterfacesInput{
		Filters: []ec2types.Filter{{Name: aws.String("status"), Values: []string{"available"}}},
	})
	for p.HasMorePages() {
		out, err := p.NextPage(ctx)
		if err != nil {
			s.Err = err
			return s
		}
		for _, e := range out.NetworkInterfaces {
			s.Findings = append(s.Findings, Finding{
				Resource: aws.ToString(e.NetworkInterfaceId),
				Detail:   "available (detached) in " + aws.ToString(e.AvailabilityZone),
			})
		}
	}
	return s
}

func checkStoppedInstances(ctx context.Context, cfg aws.Config) Section {
	s := Section{Title: "Stopped EC2 instances (EBS still billed)", Category: "waste", Empty: "none"}
	cl := ec2.NewFromConfig(cfg)
	p := ec2.NewDescribeInstancesPaginator(cl, &ec2.DescribeInstancesInput{
		Filters: []ec2types.Filter{{Name: aws.String("instance-state-name"), Values: []string{"stopped"}}},
	})
	for p.HasMorePages() {
		out, err := p.NextPage(ctx)
		if err != nil {
			s.Err = err
			return s
		}
		for _, r := range out.Reservations {
			for _, inst := range r.Instances {
				s.Findings = append(s.Findings, Finding{
					Resource: aws.ToString(inst.InstanceId),
					Detail:   fmt.Sprintf("%s, name=%q", inst.InstanceType, nameTag(inst.Tags)),
					Note:     "stopped",
				})
			}
		}
	}
	return s
}

func checkOldSnapshots(ctx context.Context, cfg aws.Config) Section {
	s := Section{Title: fmt.Sprintf("EBS snapshots older than %d days", maxAgeDays), Category: "waste", Empty: "none"}
	cl := ec2.NewFromConfig(cfg)
	cutoff := time.Now().AddDate(0, 0, -maxAgeDays)
	p := ec2.NewDescribeSnapshotsPaginator(cl, &ec2.DescribeSnapshotsInput{OwnerIds: []string{"self"}})
	for p.HasMorePages() {
		out, err := p.NextPage(ctx)
		if err != nil {
			s.Err = err
			return s
		}
		for _, snap := range out.Snapshots {
			if snap.StartTime != nil && snap.StartTime.Before(cutoff) {
				gb := aws.ToInt32(snap.VolumeSize)
				s.Findings = append(s.Findings, Finding{
					Resource: aws.ToString(snap.SnapshotId),
					Detail:   fmt.Sprintf("%d GiB, %s", gb, snap.StartTime.Format("2006-01-02")),
					Note:     fmt.Sprintf("<=~$%.2f/mo list price (snapshots bill incrementally — see Actual spend)", float64(gb)*0.05),
				})
			}
		}
	}
	return s
}

func checkUnusedSecurityGroups(ctx context.Context, cfg aws.Config) Section {
	s := Section{Title: "Security groups not attached to any ENI", Category: "waste",
		Empty: "none (every non-default SG is in use)"}
	cl := ec2.NewFromConfig(cfg)

	inUse := map[string]bool{}
	pe := ec2.NewDescribeNetworkInterfacesPaginator(cl, &ec2.DescribeNetworkInterfacesInput{})
	for pe.HasMorePages() {
		out, err := pe.NextPage(ctx)
		if err != nil {
			s.Err = err
			return s
		}
		for _, e := range out.NetworkInterfaces {
			for _, g := range e.Groups {
				inUse[aws.ToString(g.GroupId)] = true
			}
		}
	}

	pg := ec2.NewDescribeSecurityGroupsPaginator(cl, &ec2.DescribeSecurityGroupsInput{})
	for pg.HasMorePages() {
		out, err := pg.NextPage(ctx)
		if err != nil {
			s.Err = err
			return s
		}
		for _, sg := range out.SecurityGroups {
			if aws.ToString(sg.GroupName) == "default" {
				continue
			}
			if !inUse[aws.ToString(sg.GroupId)] {
				s.Findings = append(s.Findings, Finding{
					Resource: aws.ToString(sg.GroupId),
					Detail:   aws.ToString(sg.GroupName),
					Note:     "not on an ENI (may still be referenced by RDS/ELB/another SG)",
				})
			}
		}
	}
	return s
}

func checkS3Hygiene(ctx context.Context, cfg aws.Config) Section {
	s := Section{Title: "S3 buckets: public-risk or unencrypted", Category: "security",
		Empty: "none — all buckets block public access and have default encryption"}
	base := s3.NewFromConfig(cfg)
	lb, err := base.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil {
		s.Err = err
		return s
	}
	clients := map[string]*s3.Client{}
	clientFor := func(region string) *s3.Client {
		if region == "" {
			region = "us-east-1"
		}
		if c, ok := clients[region]; ok {
			return c
		}
		rc := cfg.Copy()
		rc.Region = region
		c := s3.NewFromConfig(rc)
		clients[region] = c
		return c
	}

	for _, b := range lb.Buckets {
		name := aws.ToString(b.Name)
		region := "us-east-1"
		if loc, err := base.GetBucketLocation(ctx, &s3.GetBucketLocationInput{Bucket: aws.String(name)}); err == nil {
			if string(loc.LocationConstraint) != "" {
				region = string(loc.LocationConstraint)
			}
		}
		rc := clientFor(region)

		publicRisk := false
		publicDesc := "block set"
		if pab, err := rc.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: aws.String(name)}); err != nil {
			publicRisk = true
			publicDesc = "NO public-access block"
		} else if c := pab.PublicAccessBlockConfiguration; c == nil ||
			!aws.ToBool(c.BlockPublicAcls) || !aws.ToBool(c.BlockPublicPolicy) ||
			!aws.ToBool(c.IgnorePublicAcls) || !aws.ToBool(c.RestrictPublicBuckets) {
			publicRisk = true
			publicDesc = "PARTIAL public-access block"
		}

		unencrypted := false
		if _, err := rc.GetBucketEncryption(ctx, &s3.GetBucketEncryptionInput{Bucket: aws.String(name)}); err != nil {
			unencrypted = true
		}

		if publicRisk || unencrypted {
			flags := []string{}
			if publicRisk {
				flags = append(flags, publicDesc)
			}
			if unencrypted {
				flags = append(flags, "no default encryption")
			}
			s.Findings = append(s.Findings, Finding{
				Resource: name,
				Detail:   "region " + region,
				Note:     strings.Join(flags, "; "),
			})
		}
	}
	return s
}

func checkLogRetention(ctx context.Context, cfg aws.Config) Section {
	s := Section{Title: "CloudWatch log groups with no retention (kept forever)", Category: "waste", Empty: "none"}
	cl := cloudwatchlogs.NewFromConfig(cfg)
	p := cloudwatchlogs.NewDescribeLogGroupsPaginator(cl, &cloudwatchlogs.DescribeLogGroupsInput{})
	for p.HasMorePages() {
		out, err := p.NextPage(ctx)
		if err != nil {
			s.Err = err
			return s
		}
		for _, g := range out.LogGroups {
			if g.RetentionInDays == nil {
				mb := float64(aws.ToInt64(g.StoredBytes)) / (1024 * 1024)
				s.Findings = append(s.Findings, Finding{
					Resource: aws.ToString(g.LogGroupName),
					Detail:   fmt.Sprintf("%.1f MB stored", mb),
					Note:     "never expires",
				})
			}
		}
	}
	return s
}

func checkIAMHygiene(ctx context.Context, cfg aws.Config) Section {
	s := Section{Title: "IAM: users without MFA, and old access keys", Category: "security", Empty: "none"}
	cl := iam.NewFromConfig(cfg)
	cutoff := time.Now().AddDate(0, 0, -maxAgeDays)
	p := iam.NewListUsersPaginator(cl, &iam.ListUsersInput{})
	for p.HasMorePages() {
		out, err := p.NextPage(ctx)
		if err != nil {
			s.Err = err
			return s
		}
		for _, u := range out.Users {
			uname := aws.ToString(u.UserName)
			if mfa, err := cl.ListMFADevices(ctx, &iam.ListMFADevicesInput{UserName: aws.String(uname)}); err == nil && len(mfa.MFADevices) == 0 {
				s.Findings = append(s.Findings, Finding{Resource: uname, Detail: "no MFA device", Note: "security"})
			}
			if keys, err := cl.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String(uname)}); err == nil {
				for _, k := range keys.AccessKeyMetadata {
					if k.CreateDate != nil && k.CreateDate.Before(cutoff) {
						s.Findings = append(s.Findings, Finding{
							Resource: uname,
							Detail:   fmt.Sprintf("access key %s created %s", aws.ToString(k.AccessKeyId), k.CreateDate.Format("2006-01-02")),
							Note:     "rotate",
						})
					}
				}
			}
		}
	}
	return s
}

func checkRoute53Email(ctx context.Context, cfg aws.Config) Section {
	s := Section{Title: "Route 53 zones — which still receive email (MX)", Category: "info", Empty: "no hosted zones"}
	cl := route53.NewFromConfig(cfg)
	zones, err := cl.ListHostedZones(ctx, &route53.ListHostedZonesInput{})
	if err != nil {
		s.Err = err
		return s
	}
	for _, z := range zones.HostedZones {
		zoneName := aws.ToString(z.Name)
		zoneID := strings.TrimPrefix(aws.ToString(z.Id), "/hostedzone/")
		hasMX := false
		if rr, err := cl.ListResourceRecordSets(ctx, &route53.ListResourceRecordSetsInput{HostedZoneId: aws.String(zoneID)}); err == nil {
			for _, r := range rr.ResourceRecordSets {
				if r.Type == r53types.RRTypeMx && aws.ToString(r.Name) == zoneName {
					hasMX = true
					break
				}
			}
		}
		detail := "no MX — not receiving email"
		if hasMX {
			detail = "MX present — receives email"
		}
		s.Findings = append(s.Findings, Finding{Resource: strings.TrimSuffix(zoneName, "."), Detail: detail})
	}
	return s
}

func checkActualSpend(ctx context.Context, cfg aws.Config) Section {
	s := Section{Title: "Actual spend last full month (Cost Explorer)", Category: "info", Empty: "no data"}
	cecfg := cfg.Copy()
	cecfg.Region = "us-east-1" // Cost Explorer is served only from us-east-1
	cl := costexplorer.NewFromConfig(cecfg)

	now := time.Now().UTC()
	firstThis := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	start := firstThis.AddDate(0, -1, 0).Format("2006-01-02")
	end := firstThis.Format("2006-01-02")
	period := &cetypes.DateInterval{Start: aws.String(start), End: aws.String(end)}

	ask := func(filter *cetypes.Expression) (string, error) {
		in := &costexplorer.GetCostAndUsageInput{
			TimePeriod:  period,
			Granularity: cetypes.GranularityMonthly,
			Metrics:     []string{"UnblendedCost"},
		}
		if filter != nil {
			in.Filter = filter
		}
		out, err := cl.GetCostAndUsage(ctx, in)
		if err != nil {
			return "", err
		}
		if len(out.ResultsByTime) == 0 {
			return "0", nil
		}
		return aws.ToString(out.ResultsByTime[0].Total["UnblendedCost"].Amount), nil
	}

	total, err := ask(nil)
	if err != nil {
		s.Err = err // likely a ce:GetCostAndUsage permission gap
		return s
	}
	snaps, serr := ask(&cetypes.Expression{
		Dimensions: &cetypes.DimensionValues{
			Key:    cetypes.DimensionUsageTypeGroup,
			Values: []string{"EC2: EBS - Snapshots"},
		},
	})
	if serr != nil {
		snaps = "n/a"
	}

	s.Findings = append(s.Findings,
		Finding{Resource: start + " to " + end, Detail: "window (last full calendar month)"},
		Finding{Resource: "Total account", Detail: usdStr(total)},
		Finding{Resource: "EBS snapshots", Detail: usdStr(snaps),
			Note: "real incremental cost — trust this over the per-snapshot list-price estimates above"},
	)
	return s
}

func usdStr(v string) string {
	if f, err := strconv.ParseFloat(v, 64); err == nil {
		return fmt.Sprintf("$%.2f", f)
	}
	return v
}

// ---------------- helpers & output ----------------

func nameTag(tags []ec2types.Tag) string {
	for _, t := range tags {
		if aws.ToString(t.Key) == "Name" {
			return aws.ToString(t.Value)
		}
	}
	return ""
}

func apiCode(err error) string {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		return ae.ErrorCode()
	}
	return ""
}

func printReport(w *os.File, acct, arn, region string, results []Section, md bool) {
	// stable order: waste, security, info
	rank := map[string]int{"waste": 0, "security": 1, "info": 2}
	sort.SliceStable(results, func(i, j int) bool { return rank[results[i].Category] < rank[results[j].Category] })

	flagged := 0
	for _, s := range results {
		if s.Err == nil {
			flagged += len(s.Findings)
		}
	}

	if md {
		fmt.Fprintf(w, "# sudsy — AWS hygiene report\n\n")
		fmt.Fprintf(w, "- Account: `%s`\n- Identity: `%s`\n- Region: `%s`\n- Scanned: %s\n- Total findings: **%d**\n\n",
			acct, arn, region, time.Now().Format("2006-01-02 15:04"), flagged)
	} else {
		fmt.Fprintf(w, "\n==== sudsy — AWS hygiene scan ====\n")
		fmt.Fprintf(w, "account %s | region %s | %d findings\n", acct, region, flagged)
		fmt.Fprintf(w, "%s\n", arn)
	}

	for _, s := range results {
		title := fmt.Sprintf("[%s] %s", strings.ToUpper(s.Category), s.Title)
		if md {
			fmt.Fprintf(w, "## %s\n\n", title)
		} else {
			fmt.Fprintf(w, "\n%s\n%s\n", title, strings.Repeat("-", len(title)))
		}
		switch {
		case s.Err != nil:
			code := apiCode(s.Err)
			if code == "" {
				code = s.Err.Error()
			}
			if md {
				fmt.Fprintf(w, "_error: %s_\n\n", code)
			} else {
				fmt.Fprintf(w, "  error: %s\n", code)
			}
		case len(s.Findings) == 0:
			if md {
				fmt.Fprintf(w, "%s\n\n", s.Empty)
			} else {
				fmt.Fprintf(w, "  %s\n", s.Empty)
			}
		default:
			for _, f := range s.Findings {
				line := f.Resource
				if f.Detail != "" {
					line += " — " + f.Detail
				}
				if f.Note != "" {
					line += "  (" + f.Note + ")"
				}
				if md {
					fmt.Fprintf(w, "- %s\n", line)
				} else {
					fmt.Fprintf(w, "  • %s\n", line)
				}
			}
			if md {
				fmt.Fprintln(w)
			}
		}
	}
}

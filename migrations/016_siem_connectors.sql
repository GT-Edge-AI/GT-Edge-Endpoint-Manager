-- 0.6.7 (Tom, Dec 8 12:52 AM): the Endpoint Manager offers the same SIEM connectors as GT Edge Desktop: Microsoft Sentinel,
-- Google SecOps and CrowdStrike Falcon LogScale join the existing seven. Still one row per connector, all off by default.
ALTER TABLE forward_destinations DROP CONSTRAINT IF EXISTS forward_destinations_id_check;
ALTER TABLE forward_destinations ADD CONSTRAINT forward_destinations_id_check CHECK (id IN ('splunk','datadog','sumo','qradar','elastic','sentinel','secops','logscale','syslog','webhook'));

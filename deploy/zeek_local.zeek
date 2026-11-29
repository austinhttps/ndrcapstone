##! Zeek local site configuration for NDR & Encrypted Botnet Fingerprinting
##! Enables JSON-formatted logging and HASSH SSH client/server fingerprinting.

@load base/protocols/conn
@load base/protocols/ssh

# Load HASSH package installed via zkg (zkg install hassh)
@load packages/hassh

# Output all Zeek logs in JSON format for deterministic Python pipeline ingestion
redef LogAscii::use_json = T;
redef LogAscii::json_timestamps = JSON::TS_ISO8601;

# Ignore NIC checksum offloading (required on AWS EC2 ENA / virtualized NICs)
redef ignore_checksums = T;

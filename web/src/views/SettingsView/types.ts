import { OverlayToaster } from "@blueprintjs/core";
import React from "react";
import type { UserInfo } from "../../types/auth";

export interface TtlOverrideRule {
  enabled: boolean;
  ttl: number;
}

export interface TtlOverrideSettings {
  pass?: TtlOverrideRule;
  redirect?: TtlOverrideRule;
  block?: TtlOverrideRule;
}

export interface PauseFilteringSettings {
  enabled: boolean;
  duration_seconds: number;
  expires_at: number;
}

export interface DnsRefs {
  teacher_ids: string[];
  disabled_teacher_ids?: string[];
  allow_resolver_ids: string[];
  upstream_id?: string;
}

export interface ProfileSettings {
  upstream: string[]; // Materialized legacy upstream; dns_refs is the source of truth
  dns_refs?: DnsRefs;
  allow_resolvers?: string[];
  ecs: {
    enabled: boolean;
    use_client_ip: boolean;
    ipv4_cidr?: string;
    ipv6_cidr?: string;
  };
  log_retention_days: number;
  skip_log_on_pass?: boolean;
  default_policy: "ALLOW" | "BLOCK";
  block_mode?: "NULL_IP" | "NXDOMAIN" | "NODATA" | "CUSTOM_IP";
  custom_block_ipv4?: string;
  custom_block_ipv6?: string;
  best_effort_ech?: {
    enabled: boolean;
    fronting_domain?: string;
    skip_existing?: boolean;
  };
  ttl_override?: TtlOverrideSettings;
  pause_filtering?: PauseFilteringSettings;
  domain_decisions?: {
    enabled?: boolean;
    classifier_url?: string;
    learning_enabled?: boolean;
    unknown_policy?: "BLOCK" | "FAIL" | "ALLOW" | "DEFAULT"; // DEFAULT is legacy, read as ALLOW
    endpoints?: Array<{
      id: string;
      name: string;
      url: string;
      enabled: boolean;
      order: number;
      account_group: string;
    }>;
    health?: unknown;
    quota?: unknown;
    telegram?: unknown;
  };
}

export interface Profile {
  id: string; // 6-char ID
  profile_key?: string;
  owner_id: string;
  name: string;
  settings: string; // JSON string of ProfileSettings
  created_at: number;
  updated_at: number;
}

export interface SettingsViewProps {
  profileId: string;
  toasterRef?: React.RefObject<OverlayToaster | null>;
  currentUser: UserInfo | null;
  onSavingChange?: (saving: boolean) => void;
}

export interface ResolutionResult {
  answer: any;
  ttl: number;
  action: "PASS" | "BLOCK" | "REDIRECT" | "FAIL";
  reason?: string;
  latency?: number;
  timings?: Record<string, number>;
  diagnostics?: {
    upstream_url: string;
    method: string;
    status: number;
    status_text?: string;
    error_detail?: string;
    response_body?: string;
    cf_ray?: string;
    response_text?: string;
    sent_dns_param?: string;
  };
}

export interface TestResponse extends ResolutionResult {
  client_ip: string;
  geo_country: string;
  answers: { type: string; data: string; ttl: number }[];
}

export type IndicatorType = 'file' | 'url' | 'domain' | 'ip_address';

export type WorkspaceMode = 'universal' | 'file' | 'url' | 'network';

export interface VtAnalysisStats {
  malicious: number;
  suspicious: number;
  undetected: number;
  harmless: number;
  timeout: number;
  'confirmed-timeout'?: number;
  failure?: number;
  'type-unsupported'?: number;
}

export interface VtEngineResult {
  category:
    | 'malicious'
    | 'suspicious'
    | 'undetected'
    | 'harmless'
    | 'timeout'
    | 'confirmed-timeout'
    | 'failure'
    | 'type-unsupported';
  engine_name: string;
  engine_version?: string;
  result: string | null;
  method?: string;
  engine_update?: string;
}

export interface VtDnsRecord {
  type: string;
  value: string;
  ttl?: number;
}

export interface VtReportAttributes {
  // Common
  last_analysis_stats?: VtAnalysisStats;
  last_analysis_results?: Record<string, VtEngineResult>;
  last_analysis_date?: number;
  first_submission_date?: number;
  last_submission_date?: number;
  reputation?: number;
  total_votes?: {
    harmless: number;
    malicious: number;
  };
  tags?: string[];

  // File specific
  meaningful_name?: string;
  names?: string[];
  md5?: string;
  sha1?: string;
  sha256?: string;
  ssdeep?: string;
  tlsh?: string;
  size?: number;
  type_description?: string;
  type_tag?: string;
  magic?: string;
  times_submitted?: number;
  signature_info?: Record<string, string>;

  // URL specific
  url?: string;
  last_final_url?: string;
  title?: string;
  last_http_response_code?: number;
  last_http_response_content_length?: number;
  redirection_chain?: string[];
  categories?: Record<string, string>;
  threat_names?: string[];

  // Domain specific
  registrar?: string;
  creation_date?: number;
  expiration_date?: number;
  last_update_date?: number;
  last_dns_records?: VtDnsRecord[];
  last_https_certificate?: {
    subject?: Record<string, string>;
    issuer?: Record<string, string>;
    validity?: {
      not_before?: string;
      not_after?: string;
    };
    thumbprint_sha256?: string;
  };
  popularity_ranks?: Record<string, {rank: number; timestamp: number}>;
  whois?: string;

  // IP specific
  asn?: number;
  as_owner?: string;
  country?: string;
  continent?: string;
  network?: string;
  regional_internet_registry?: string;
}

export interface VtObjectResponse {
  data: {
    id: string;
    type: IndicatorType | string;
    attributes: VtReportAttributes;
    links?: {
      self?: string;
    };
  };
}

export interface VtAnalysisObjectResponse {
  data: {
    id: string;
    type: 'analysis';
    attributes: {
      date?: number;
      status: 'queued' | 'in-progress' | 'completed';
      stats?: VtAnalysisStats;
      results?: Record<string, VtEngineResult>;
    };
  };
}

export interface ApiLookupResponse {
  indicatorType: IndicatorType;
  query: string;
  urlId?: string;
  fileName?: string;
  fileSize?: number;
  pending?: boolean;
  pendingLookup?: boolean;
  report?: VtObjectResponse;
  analysis?: VtAnalysisObjectResponse;
}

export interface HistoryItem {
  id: string;
  indicatorType: IndicatorType;
  query: string;
  label: string;
  malicious: number;
  totalEngines: number;
  timestamp: number;
  urlId?: string;
}

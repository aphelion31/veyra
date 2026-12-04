export interface VeyraClientOptions {
  apiKey?: string;
  timeoutMs?: number;
}

export interface LookupQueryOptions {
  source?: "local" | "mmdb" | "hybrid";
  rdap?: boolean;
  refresh?: boolean;
}

export interface VeyraLookupResponse {
  ip: string;
  country: string | null;
  country_code: string | null;
  is_eu: boolean;
  city: string | null;
  continent: string | null;
  latitude: number | null;
  longitude: number | null;
  time_zone: string | null;
  postal_code: string | null;
  subdivision: string | null;
  currency_code: string | null;
  calling_code: string | null;
  is_anycast: boolean;
  is_satellite: boolean;
  asn?: {
    asn?: string;
    route?: string;
    netname?: string;
    name?: string;
    country_code?: string;
    domain?: string;
    type?: string;
    rir?: string;
  };
  privacy: {
    is_abuser: boolean;
    is_anonymous: boolean;
    is_bogon: boolean;
    is_hosting: boolean;
    is_icloud_relay: boolean;
    is_proxy: boolean;
    is_tor: boolean;
    is_vpn: boolean;
  };
  company?: {
    name?: string;
    domain?: string;
    country_code?: string;
    type?: string;
  };
  abuse?: {
    address?: string;
    country_code?: string;
    email?: string;
    name?: string;
    network?: string;
    phone?: string;
  };
}

export declare class VeyraClient {
  constructor(baseUrl?: string, options?: VeyraClientOptions);
  lookup(ip?: string, query?: LookupQueryOptions): Promise<VeyraLookupResponse>;
  field(ip: string, fieldName: string): Promise<string>;
  bulk(ips: string[]): Promise<Record<string, VeyraLookupResponse>>;
  citGeoIp(ip: string): Promise<Record<string, unknown>>;
}

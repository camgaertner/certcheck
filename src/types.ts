export interface ChainCertInfo {
  label: string;
  subject: string;
  keyAlgorithm: string;
  isP256: boolean;
}

export interface CertInfo {
  state: string;
  isP256: boolean;
  isPqc: boolean;
  chain: ChainCertInfo[];
  issuer: string;
  validFrom: number;
  validTo: number;
  isEV: boolean;
}

export interface CertInfoResponse extends CertInfo {
  url: string;
}

export interface GetCertInfoMessage {
  type: "get-cert-info";
}

export interface Tlv {
  tag: number;
  start: number;
  end: number;
}

export interface KeyInspection {
  keyAlgorithm: string;
  isP256: boolean;
  isMlkem: boolean;
}

export interface StoredCertInfo {
  info: CertInfo;
  expiresAt: number;
}

export type IconState = "secure" | "unsecure" | "pqc";

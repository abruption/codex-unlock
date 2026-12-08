/** Type-only models for the CLI's JSON v1 contract; no executable library API. */
import type {
  CheckInstallResult,
  CheckUpdateResult,
  CliErrorResult,
  InspectionResult,
  ListResult,
  UnlockResult,
} from "./types.js";

export type {
  CheckInstallResult,
  CheckUpdateResult,
  Classification,
  ClientUpdate,
  CliErrorCode,
  CliErrorResult,
  CommandName,
  InstallCandidate,
  InspectionResult,
  ListResult,
  LockHolder,
  LockInspection,
  LockProbe,
  NativeGuardEvidence,
  ProbeStatus,
  ProcessInfo,
  ProcessObservationStatus,
  ProcessStartObservation,
  PublicFileSnapshot,
  TranscriptInspection,
  TranscriptRecord,
  TranscriptStatus,
  UnlockOutcome,
  UnlockResult,
} from "./types.js";

/** A command result or structured CLI error, not a runtime JSON validator. */
export type JsonResult =
  | ListResult
  | InspectionResult
  | UnlockResult
  | CheckUpdateResult
  | CliErrorResult;

/** Result of explicitly invoking the offline installation diagnostic. */
export type CheckInstallJsonResult = CheckInstallResult | (
  Omit<CliErrorResult, "command" | "clientUpdate"> & { command: "check-install" }
);

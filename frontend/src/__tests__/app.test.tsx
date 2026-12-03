import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { ProvidersView } from "../features/providers/ProvidersView";
import { VPSControlView } from "../features/vps/VPSControlView";
import type { Tier2ApprovalChallenge, User } from "../api/types";

const OWNER: User = {
  id: "u-owner",
  username: "alice",
  display_name: "Alice Owner",
  role: "owner",
  has_totp: true,
  has_webauthn: true,
  token_budget_monthly: null,
  usd_budget_monthly: null,
  disabled_at: null,
  created_at: 1,
};

const VIEWER: User = { ...OWNER, id: "u-viewer", username: "eve", display_name: "Eve Viewer", role: "viewer" };

function jsonResp(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  window.localStorage?.clear?.();
  window.sessionStorage?.clear?.();
});

describe("Deified Hermes Minimal 3-View Core Shell", () => {
  it("renders TOTP login, boots pure minimal Workspace + Settings views, and never stores session tokens in Web Storage", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/auth/me") return jsonResp({ detail: "Auth required" }, 401);
      return jsonResp({});
    });

    render(<App />);
    expect(await screen.findByText("Deified Hermes")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Sign In with TOTP/i })).toBeInTheDocument();

    fetchMock.mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/auth/totp/verify") return jsonResp({ user: OWNER });
      if (url === "/api/auth/me") {
        return jsonResp({ user: OWNER, broker_approval_origin: "https://approve.example.invalid" });
      }
      if (url === "/api/workspaces") return jsonResp({ workspaces: [] });
      if (url === "/api/plugins") return jsonResp({ plugins: [] });
      return jsonResp({});
    });

    const user = userEvent.setup();
    await user.type(screen.getByLabelText(/Username/i), "alice");
    await user.type(screen.getByLabelText(/6-Digit TOTP Code/i), "287082");
    await user.click(screen.getByRole("button", { name: /Sign In with TOTP/i }));

    expect(await screen.findByText("Alice Owner")).toBeInTheDocument();
    // Only minimal Workspace + Settings in top nav; no hardcoded VPS tab when zero addons mounted!
    expect(screen.getByRole("button", { name: "Workspace" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Settings" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /VPS/i })).not.toBeInTheDocument();
    expect(window.localStorage?.length ?? 0).toBe(0);
    expect(window.sessionStorage?.length ?? 0).toBe(0);
  });

  it("dynamically mounts workspace_tab UI slots and applies workspace CSS theme variables when addons are active", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/auth/me") {
        return jsonResp({ user: OWNER, broker_approval_origin: "https://approve.example.invalid" });
      }
      if (url === "/api/workspaces") {
        return jsonResp({
          workspaces: [
            {
              id: "ws-ecomm",
              slug: "shop-eu",
              name: "EU Storefront",
              kind: "ecommerce",
              owner_user_id: "u-owner",
              default_model_group: "main",
              metadata: { theme: { accent: "#38bdf8", bg: "#0b1120" } },
              status: "active",
              created_at: 1,
            },
          ],
        });
      }
      if (url === "/api/plugins") {
        return jsonResp({
          plugins: [
            {
              id: "deify.vps-ops",
              name: "VPS & Host Operations Console",
              version: "1.0.0",
              tier: "isolated",
              permissions: {
                secrets: [],
                network_egress: ["none"],
                workspace_fs: "none",
                external_control: "tier0",
                ui_widget: "declarative",
                routes: [],
              },
              ui_slots: [
                {
                  slot_id: "deify.vps-ops.tab",
                  mode: "declarative",
                  surface: "workspace_tab",
                  title: "VPS Ops",
                  config: { surface: "workspace_tab", title: "VPS Ops", blocks: [] },
                },
              ],
            },
          ],
        });
      }
      if (url.includes("/sessions")) return jsonResp({ sessions: [] });
      return jsonResp({});
    });

    const { container } = render(<App />);
    expect(await screen.findByRole("button", { name: "VPS Ops" })).toBeInTheDocument();
    expect(screen.getAllByText("ecommerce").length).toBeGreaterThanOrEqual(1);
    const shell = container.querySelector(".dh-shell") as HTMLElement;
    expect(shell.style.getPropertyValue("--dh-accent")).toBe("#38bdf8");
    expect(shell.style.getPropertyValue("--dh-bg")).toBe("#0b1120");
  });

  it("hides Settings and write controls for Viewer role", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/auth/me") {
        return jsonResp({ user: VIEWER, broker_approval_origin: "https://approve.example.invalid" });
      }
      if (url === "/api/workspaces") {
        return jsonResp({
          workspaces: [
            {
              id: "ws-1",
              slug: "ops",
              name: "Ops Room",
              kind: "team",
              owner_user_id: "u-owner",
              default_model_group: "main",
              status: "active",
              created_at: 1,
            },
          ],
        });
      }
      if (url === "/api/plugins") return jsonResp({ plugins: [] });
      if (url.includes("/sessions")) return jsonResp({ sessions: [] });
      return jsonResp({});
    });

    render(<App />);
    expect(await screen.findByText("Eve Viewer")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Settings" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "+ New" })).not.toBeInTheDocument();
    expect(await screen.findByText(/Read-only Viewer mode/i)).toBeInTheDocument();
  });

  it("hands off Tier 2 approvals strictly to the dedicated broker origin with rel=noopener noreferrer", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      jsonResp({
        connected: true,
        broker_approval_origin: "https://approve.example.invalid",
        can_mutate: true,
        metrics: null,
      })
    );
    const challenge: Tier2ApprovalChallenge = {
      status: "approval_required",
      approval_id: "appr_999",
      action_hash: "f".repeat(64),
      expires_at: "2026-11-29T02:00:00Z",
      summary: '{"method":"host.exec","params":{"argv":["uptime"]}}',
      approval_url: "https://approve.example.invalid/broker-auth/challenge/appr_999",
    };

    render(
      <VPSControlView
        user={OWNER}
        workspaceId="ws-1"
        brokerApprovalOrigin="https://approve.example.invalid"
        pendingApproval={challenge}
        onPendingApproval={() => {}}
      />
    );

    const card = await screen.findByTestId("tier2-approval-handoff");
    expect(card).toHaveTextContent("appr_999");
    expect(card).toHaveTextContent("f".repeat(64));
    const link = screen.getByRole("link", { name: /Open Host Broker Approval Page/i });
    expect(link).toHaveAttribute("href", "https://approve.example.invalid/broker-auth/challenge/appr_999");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
    expect(new URL(link.getAttribute("href")!).origin).not.toBe(window.location.origin);
  });

  it("displays only masked API key hints in ProvidersView and tests endpoint connectivity", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/providers") {
        return jsonResp({
          providers: [
            {
              id: "anth-1",
              name: "Anthropic Primary",
              wire_style: "anthropic",
              base_url: "https://api.anthropic.invalid",
              default_model: "claude-sonnet-4-6",
              models: ["claude-sonnet-4-6"],
              timeout_sec: 60,
              enabled: true,
              auth_mode: "api_key",
              api_key_hint: "4242",
              extra_headers: {},
            },
          ],
        });
      }
      if (url === "/api/provider-groups") return jsonResp({ groups: [] });
      if (url === "/api/providers/anth-1/test") {
        return jsonResp({ result: { ok: true, latency_ms: 41.2, wire_style: "anthropic", error: null } });
      }
      return jsonResp({});
    });

    render(<ProvidersView />);
    expect(await screen.findByText("Anthropic Primary")).toBeInTheDocument();
    expect(screen.getByText(/4242/)).toBeInTheDocument();

    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: /Test Connection/i }));
    await waitFor(() => expect(screen.getByText(/OK \(41.2 ms\)/)).toBeInTheDocument());
  });
});

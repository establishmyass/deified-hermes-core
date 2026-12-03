import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { DeclarativeRenderer, sanitizeSafeUrl } from "../DeclarativeRenderer";
import { SandboxedIframeHost } from "../SandboxedIframeHost";
import { createPluginRPCListener, isActionAllowedByBridge } from "../rpcBridge";

describe("G-UI-2 Zero-XSS Plugin UI Bridge", () => {
  it("strips raw HTML / XSS payloads and rejects javascript:/data: URLs in DeclarativeRenderer", () => {
    expect(sanitizeSafeUrl("javascript:alert(1)")).toBeNull();
    expect(sanitizeSafeUrl("data:text/html,<script>alert(1)</script>")).toBeNull();
    expect(sanitizeSafeUrl("https://docs.example.com/guide")).toBe("https://docs.example.com/guide");

    const { container } = render(
      <DeclarativeRenderer
        blocks={[
          {
            type: "markdown",
            text: '<img src=x onerror="alert(1)"><script>window.pwn=1</script>',
            link_url: "javascript:alert(document.cookie)",
            link_label: "Evil Link",
          },
          {
            type: "markdown",
            text: "Safe documentation",
            link_url: "https://example.com/safe",
            link_label: "Safe Link",
          },
        ]}
      />
    );

    expect(container.querySelector("script")).toBeNull();
    expect(container.querySelector("img")).toBeNull();
    expect(screen.queryByText("Evil Link")).not.toBeInTheDocument();
    const safeLink = screen.getByRole("link", { name: "Safe Link" });
    expect(safeLink).toHaveAttribute("href", "https://example.com/safe");
    expect(safeLink).toHaveAttribute("rel", "noopener noreferrer");
  });

  it("enforces exact sandbox='allow-scripts' (opaque origin) and connect-src 'none' CSP on iframes", () => {
    render(
      <SandboxedIframeHost
        pluginId="demo.widget"
        title="Demo Widget"
        htmlBody="<p>Hello isolated iframe</p>"
      />
    );
    const iframe = screen.getByTitle("Demo Widget");
    expect(iframe).toHaveAttribute("sandbox", "allow-scripts");
    expect(iframe.getAttribute("sandbox")).not.toContain("allow-same-origin");
    expect(iframe.getAttribute("sandbox")).not.toContain("allow-top-navigation");
    expect(iframe.getAttribute("sandbox")).not.toContain("allow-popups");
    expect(iframe).toHaveAttribute("referrerpolicy", "no-referrer");
    expect(iframe.getAttribute("srcdoc")).toContain("connect-src 'none'");
  });

  it("drops forged postMessage sources and blocks auth/approval/broker RPC namespaces", async () => {
    expect(isActionAllowedByBridge("auth.getSession")).toBe(false);
    expect(isActionAllowedByBridge("approval.approve")).toBe(false);
    expect(isActionAllowedByBridge("broker.exec")).toBe(false);
    expect(isActionAllowedByBridge("vps.tier2.exec")).toBe(false);
    expect(isActionAllowedByBridge("../other/tool")).toBe(false);
    expect(isActionAllowedByBridge("my_tool", ["my_tool"])).toBe(true);
    expect(isActionAllowedByBridge("undeclared_tool", ["my_tool"])).toBe(false);

    const replies: unknown[] = [];
    const fakeIframeWin = { postMessage: vi.fn((msg) => replies.push(msg)) } as unknown as Window;
    const wrongWin = { postMessage: vi.fn() } as unknown as Window;
    const dispatchRPC = vi.fn(async (_pid, action) => ({ ran: action }));

    const listener = createPluginRPCListener({
      pluginId: "demo.widget",
      getExpectedSource: () => fakeIframeWin,
      declaredActions: ["ping_tool"],
      dispatchRPC,
    });

    // 1. Message from wrong source MUST be silently dropped
    listener(
      new MessageEvent("message", {
        source: wrongWin,
        data: { type: "plugin.rpc.call", id: "1", action: "ping_tool", params: {} },
      })
    );
    expect(dispatchRPC).not.toHaveBeenCalled();

    // 2. Forged Tier 2 / auth call from real iframe MUST be rejected without dispatching
    listener(
      new MessageEvent("message", {
        source: fakeIframeWin,
        data: { type: "plugin.rpc.call", id: "2", action: "approval.approve", params: {} },
      })
    );
    expect(dispatchRPC).not.toHaveBeenCalled();
    expect(replies[0]).toMatchObject({ id: "2", ok: false });

    // 3. Valid declared action dispatches strictly to demo.widget
    listener(
      new MessageEvent("message", {
        source: fakeIframeWin,
        data: { type: "plugin.rpc.call", id: "3", action: "ping_tool", params: { n: 1 } },
      })
    );
    await vi.waitFor(() => expect(dispatchRPC).toHaveBeenCalledWith("demo.widget", "ping_tool", { n: 1 }));
    expect(replies[1]).toMatchObject({ id: "3", ok: true, result: { ran: "ping_tool" } });
  });
});

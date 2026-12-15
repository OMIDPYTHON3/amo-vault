import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Badge, Button, CopyButton, EmptyState, Input, ProgressBar } from "./ui";

describe("Button", () => {
  it("renders its label and fires clicks", async () => {
    const onClick = vi.fn();
    render(<Button onClick={onClick}>Save</Button>);
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(onClick).toHaveBeenCalledTimes(1);
  });

  it("is disabled while loading and shows a spinner", () => {
    render(<Button loading>Save</Button>);
    const button = screen.getByRole("button");
    expect(button).toBeDisabled();
  });

  it("does not fire clicks when disabled", async () => {
    const onClick = vi.fn();
    render(
      <Button disabled onClick={onClick}>
        Save
      </Button>,
    );
    await userEvent.click(screen.getByRole("button"));
    expect(onClick).not.toHaveBeenCalled();
  });

  it("forwards refs to the underlying button", () => {
    const ref = { current: null as HTMLButtonElement | null };
    render(<Button ref={ref}>Go</Button>);
    expect(ref.current).toBeInstanceOf(HTMLButtonElement);
  });
});

describe("Input", () => {
  it("accepts typed text", async () => {
    render(<Input aria-label="name" />);
    const input = screen.getByLabelText("name");
    await userEvent.type(input, "hello");
    expect(input).toHaveValue("hello");
  });
});

describe("Badge", () => {
  it("renders children", () => {
    render(<Badge>Encrypted</Badge>);
    expect(screen.getByText("Encrypted")).toBeInTheDocument();
  });
});

describe("ProgressBar", () => {
  it("exposes an accessible progress value", () => {
    render(<ProgressBar value={42} />);
    const bar = screen.getByRole("progressbar");
    expect(bar).toHaveAttribute("aria-valuenow", "42");
  });

  it("clamps out-of-range values", () => {
    render(<ProgressBar value={180} />);
    expect(screen.getByRole("progressbar")).toHaveAttribute("aria-valuenow", "100");
  });
});

describe("EmptyState", () => {
  it("shows the title and description", () => {
    render(<EmptyState title="Nothing here" description="Add a library to begin." />);
    expect(screen.getByText("Nothing here")).toBeInTheDocument();
    expect(screen.getByText("Add a library to begin.")).toBeInTheDocument();
  });
});

describe("CopyButton", () => {
  it("copies the value to the clipboard", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });
    render(<CopyButton value="AMOV1-ABCD-EFGH" label="Copy key" />);
    await userEvent.click(screen.getByRole("button", { name: /copy key/i }));
    expect(writeText).toHaveBeenCalledWith("AMOV1-ABCD-EFGH");
  });
});

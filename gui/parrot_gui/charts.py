"""Lightweight canvas charts for the dashboard."""

from __future__ import annotations

import tkinter as tk


def draw_bar_chart(canvas: tk.Canvas, labels: list[str], values: list[int], *, bar_color: str, text_color: str, muted_color: str, border_color: str) -> None:
    canvas.delete("all")
    width = max(canvas.winfo_width(), 200)
    height = max(canvas.winfo_height(), 120)
    left, right, top, bottom = 30, 12, 18, 26
    plot_width = width - left - right
    plot_height = height - top - bottom
    maximum = max(values + [1])
    canvas.create_line(left, height - bottom, width - right, height - bottom, fill=border_color)
    if not values:
        return
    slot = plot_width / len(values)
    bar_width = max(8, min(36, slot * 0.55))
    for index, (label, value) in enumerate(zip(labels, values)):
        x = left + slot * index + slot / 2
        bar_height = (value / maximum) * plot_height
        y0 = height - bottom - bar_height
        canvas.create_rectangle(x - bar_width / 2, y0, x + bar_width / 2, height - bottom, fill=bar_color, outline="")
        canvas.create_text(x, y0 - 8, text=str(value), fill=text_color, font=("Sans", 9))
        canvas.create_text(x, height - bottom + 12, text=label, fill=muted_color, font=("Sans", 8))

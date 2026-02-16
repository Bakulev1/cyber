"""Procedural cave generator + A* pathfinding demo.

Run:
    python3 interesting_code.py
"""

from __future__ import annotations

from dataclasses import dataclass
from heapq import heappop, heappush
from random import Random
from typing import Iterable

WALL = "#"
EMPTY = "."
START = "S"
GOAL = "G"
PATH = "*"


@dataclass(frozen=True)
class Point:
    x: int
    y: int


def generate_cave(width: int, height: int, wall_chance: float, seed: int) -> list[list[str]]:
    rng = Random(seed)
    grid = [[WALL if rng.random() < wall_chance else EMPTY for _ in range(width)] for _ in range(height)]

    # Make borders solid to keep cave contained.
    for x in range(width):
        grid[0][x] = WALL
        grid[height - 1][x] = WALL
    for y in range(height):
        grid[y][0] = WALL
        grid[y][width - 1] = WALL

    # Smooth random noise with a small cellular automata step.
    for _ in range(4):
        next_grid = [row[:] for row in grid]
        for y in range(1, height - 1):
            for x in range(1, width - 1):
                neighbors = sum(
                    grid[ny][nx] == WALL
                    for ny in range(y - 1, y + 2)
                    for nx in range(x - 1, x + 2)
                    if not (nx == x and ny == y)
                )
                next_grid[y][x] = WALL if neighbors >= 5 else EMPTY
        grid = next_grid

    return grid


def neighbors(p: Point, grid: list[list[str]]) -> Iterable[Point]:
    height, width = len(grid), len(grid[0])
    for dx, dy in ((1, 0), (-1, 0), (0, 1), (0, -1)):
        nx, ny = p.x + dx, p.y + dy
        if 0 <= nx < width and 0 <= ny < height and grid[ny][nx] != WALL:
            yield Point(nx, ny)


def manhattan(a: Point, b: Point) -> int:
    return abs(a.x - b.x) + abs(a.y - b.y)


def astar(grid: list[list[str]], start: Point, goal: Point) -> list[Point] | None:
    queue: list[tuple[int, int, Point]] = []
    heappush(queue, (0, 0, start))
    came_from: dict[Point, Point | None] = {start: None}
    g_cost: dict[Point, int] = {start: 0}
    ticket = 0

    while queue:
        _, _, current = heappop(queue)
        if current == goal:
            path: list[Point] = []
            while current is not None:
                path.append(current)
                current = came_from[current]
            return list(reversed(path))

        for nxt in neighbors(current, grid):
            new_cost = g_cost[current] + 1
            if nxt not in g_cost or new_cost < g_cost[nxt]:
                g_cost[nxt] = new_cost
                priority = new_cost + manhattan(nxt, goal)
                ticket += 1
                heappush(queue, (priority, ticket, nxt))
                came_from[nxt] = current

    return None


def find_open_cell(grid: list[list[str]], from_top_left: bool = True) -> Point:
    h, w = len(grid), len(grid[0])
    ys = range(h)
    xs = range(w)
    if not from_top_left:
        ys = range(h - 1, -1, -1)
        xs = range(w - 1, -1, -1)

    for y in ys:
        for x in xs:
            if grid[y][x] == EMPTY:
                return Point(x, y)
    raise ValueError("No open cells in cave")


def render(grid: list[list[str]], path: list[Point], start: Point, goal: Point) -> str:
    canvas = [row[:] for row in grid]
    for p in path:
        if p != start and p != goal:
            canvas[p.y][p.x] = PATH
    canvas[start.y][start.x] = START
    canvas[goal.y][goal.x] = GOAL
    return "\n".join("".join(row) for row in canvas)


def main() -> None:
    width, height = 51, 21
    seed = 2026
    cave = generate_cave(width, height, wall_chance=0.43, seed=seed)
    start = find_open_cell(cave, from_top_left=True)
    goal = find_open_cell(cave, from_top_left=False)

    path = astar(cave, start, goal)
    if path is None:
        print("Path not found. Try changing seed or wall density.")
        print("Seed:", seed)
        return

    print(f"Seed: {seed}")
    print(f"Path length: {len(path) - 1} steps")
    print(render(cave, path, start, goal))


if __name__ == "__main__":
    main()

# Security scoring

The security score is an integer from 1 to 100. A scan with no critical, high or medium findings scores 100.

Let C, H and M be the numbers of critical, high and medium findings:

- Critical penalty: 0 if C = 0; otherwise 45 + 15 × √(C − 1)
- High penalty: 8 × √H
- Medium penalty: 2 × √M
- Total penalty P: the sum of these penalties
- Score: 10000 / (100 + P), rounded to the nearest integer

A scan with at least one critical finding scores at most 69. A scan with at least one high finding scores at most 75. The minimum score is 1.

Repeated findings of the same severity have a diminishing effect. The score does not depend on the number of files scanned. Low and informational findings do not affect the score. The CLI, MCP server and dashboard use the same formula.

| Findings | Score |
|---|---:|
| None | 100 |
| 1 medium | 98 |
| 1 high | 75 |
| 1 critical | 69 |
| 2 critical | 63 |
| 3 critical | 60 |

Grades: A = 90–100, B = 75–89, C = 50–74, D = 25–49, F = 1–24.

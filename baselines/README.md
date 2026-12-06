# Baselines: Ansible and Chef

Occurrences, density per KLOC and share of scripts for the security smells in Ansible and Chef scripts, from
Rahman, Rahman, Parnin and Williams, "Security Smells in Ansible and Chef Scripts: A Replication Study"
(arXiv 1907.07159; Tables 13-14 for the datasets, 15-17 for occurrences, density and share of scripts).

- `ansible_chef_datasets.csv`: repositories, scripts and lines of code of the four datasets (GitHub and OpenStack).
- `ansible_chef_smells.csv`: per smell and dataset. `per_kloc_printed` is the paper's rounded density; the comparison
  recomputes it from `occurrences` and the lines of code.

How these were read and checked (2026-12-06): the tables were read from the arXiv PDF through a summarising tool,
twice, with identical numbers. For every dataset the "Combined" row equals the sum of the smell rows, and the printed
densities agree with occurrences / LOC within 0.1 (the paper truncates in places, for example 2.36 is printed as 2.3),
which also checks the lines of code. One exception: Chef/OpenStack "Combined" is printed as 31.5 where 1,972 / 63,339
lines gives 31.1. The comparison uses the recomputed values. The repository and script counts and the "% of scripts"
column cannot be checked that way and have not been compared with the PDF by eye.

The paper does not say how lines of code are counted (blank lines, comments); our densities use non-blank lines
(`docs/FULL_RUN.md`), and `scripts/rq1_density.py` also prints them per line of any kind.

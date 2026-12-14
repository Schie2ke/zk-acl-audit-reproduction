# Third-party materials

- The circuit files in [circom/circomlib](circom/circomlib/) match the corresponding files in the [circomlib](https://github.com/iden3/circomlib) 2.0.5 npm distribution. The package declares GPL-3.0. See [the license text](licenses/GPL-3.0.txt).
- TUM firewall snapshots come from the Chair for Network Architectures and Services at the Technical University of Munich. The [source and transformations](experiments/tum/#attribution) and [CC BY-NC-SA 3.0 terms](experiments/table_s7/TUM_LICENSE.txt) apply to the source data and derivatives.
- The MoJ replay studies use public Terraform revisions from [ministryofjustice/modernisation-platform](https://github.com/ministryofjustice/modernisation-platform). See [case selection](moj_pilot/), [the replay procedure](experiments/) and [implementation license](experiments/moj/LICENSE). The historical configurations are inputs to a replay, not observations of deployed infrastructure.
- The [Tor replay guide](experiments/tor_long/) describes the separate public archive inputs. Dependency versions are recorded in the npm lockfile and Go module files.

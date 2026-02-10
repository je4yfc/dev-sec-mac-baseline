# mac-baseline

This Compliance Profile ensures that all hardening projects keep the same quality. 

This attempt as a baseline was created to fill a gap in dev-sec, and I give this freely to the devsec hardening team, and thank them for all their hard work. 

## Description

This [InSpec](https://github.com/chef/inspec) compliance profile provides security best-practice tests around macOS.

## Requirements

- InSpec >= 4.6.3

## Platform

- macOS

## Usage

```sh
# run profile locally and directly from GitHub
inspec exec https://github.com/dev-sec/mac-baseline

# run profile locally
git clone https://github.com/dev-sec/mac-baseline
inspec exec mac-baseline
```

## License and Author

- Joseph Erdosy 
- DevSec Hardening Framework Team

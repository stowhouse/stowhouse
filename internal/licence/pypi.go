package licence

import (
	"slices"
	"strings"
)

// classifierIDs maps the PyPI trove licence classifiers that name exactly
// one licence version to its SPDX identifier. Classifiers that leave the
// version or variant open ("BSD License", "GNU General Public License
// (GPL)", "Artistic License") are not here: no identifier says what they
// mean. "Apache Software License" is the exception, mapped to Apache-2.0
// as PyPI tooling and the classifier's own users overwhelmingly mean it.
var classifierIDs = map[string]string{
	"License :: CC0 1.0 Universal (CC0 1.0) Public Domain Dedication":                            "CC0-1.0",
	"License :: OSI Approved :: Apache Software License":                                         "Apache-2.0",
	"License :: OSI Approved :: Blue Oak Model License (BlueOak-1.0.0)":                          "BlueOak-1.0.0",
	"License :: OSI Approved :: Boost Software License 1.0 (BSL-1.0)":                            "BSL-1.0",
	"License :: OSI Approved :: CEA CNRS Inria Logiciel Libre License, version 2.1 (CeCILL-2.1)": "CECILL-2.1",
	"License :: OSI Approved :: Common Development and Distribution License 1.0 (CDDL-1.0)":      "CDDL-1.0",
	"License :: OSI Approved :: Eclipse Public License 1.0 (EPL-1.0)":                            "EPL-1.0",
	"License :: OSI Approved :: Eclipse Public License 2.0 (EPL-2.0)":                            "EPL-2.0",
	"License :: OSI Approved :: European Union Public Licence 1.0 (EUPL 1.0)":                    "EUPL-1.0",
	"License :: OSI Approved :: European Union Public Licence 1.1 (EUPL 1.1)":                    "EUPL-1.1",
	"License :: OSI Approved :: European Union Public Licence 1.2 (EUPL 1.2)":                    "EUPL-1.2",
	"License :: OSI Approved :: GNU Affero General Public License v3":                            "AGPL-3.0-only",
	"License :: OSI Approved :: GNU Affero General Public License v3 or later (AGPLv3+)":         "AGPL-3.0-or-later",
	"License :: OSI Approved :: GNU General Public License v2 (GPLv2)":                           "GPL-2.0-only",
	"License :: OSI Approved :: GNU General Public License v2 or later (GPLv2+)":                 "GPL-2.0-or-later",
	"License :: OSI Approved :: GNU General Public License v3 (GPLv3)":                           "GPL-3.0-only",
	"License :: OSI Approved :: GNU General Public License v3 or later (GPLv3+)":                 "GPL-3.0-or-later",
	"License :: OSI Approved :: GNU Lesser General Public License v2 (LGPLv2)":                   "LGPL-2.0-only",
	"License :: OSI Approved :: GNU Lesser General Public License v2 or later (LGPLv2+)":         "LGPL-2.0-or-later",
	"License :: OSI Approved :: GNU Lesser General Public License v3 (LGPLv3)":                   "LGPL-3.0-only",
	"License :: OSI Approved :: GNU Lesser General Public License v3 or later (LGPLv3+)":         "LGPL-3.0-or-later",
	"License :: OSI Approved :: Historical Permission Notice and Disclaimer (HPND)":              "HPND",
	"License :: OSI Approved :: ISC License (ISCL)":                                              "ISC",
	"License :: OSI Approved :: MIT License":                                                     "MIT",
	"License :: OSI Approved :: MIT No Attribution License (MIT-0)":                              "MIT-0",
	"License :: OSI Approved :: Microsoft Public License (MS-PL)":                                "MS-PL",
	"License :: OSI Approved :: Microsoft Reciprocal License (MS-RL)":                            "MS-RL",
	"License :: OSI Approved :: Mozilla Public License 1.0 (MPL)":                                "MPL-1.0",
	"License :: OSI Approved :: Mozilla Public License 1.1 (MPL 1.1)":                            "MPL-1.1",
	"License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)":                            "MPL-2.0",
	"License :: OSI Approved :: Open Software License 3.0 (OSL-3.0)":                             "OSL-3.0",
	"License :: OSI Approved :: PostgreSQL License":                                              "PostgreSQL",
	"License :: OSI Approved :: Python Software Foundation License":                              "PSF-2.0",
	"License :: OSI Approved :: Sun Industry Standards Source License (SISSL)":                   "SISSL",
	"License :: OSI Approved :: The Unlicense (Unlicense)":                                       "Unlicense",
	"License :: OSI Approved :: Universal Permissive License (UPL)":                              "UPL-1.0",
	"License :: OSI Approved :: W3C License":                                                     "W3C",
	"License :: OSI Approved :: zlib/libpng License":                                             "Zlib",
}

// licenceCategories are licence classifiers that only group others and
// say nothing about the licence on their own.
var licenceCategories = []string{"License :: OSI Approved", "License :: DFSG approved"}

// FromPyPI returns a PyPI release's declared licences, by PEP 639: its
// License-Expression (expression) when it has one, else what its licence
// trove classifiers say, else nil (unknown).
//
// Each licence classifier becomes one entry: its SPDX identifier when it
// names exactly one licence (classifierIDs), or the classifier itself when
// it does not, which the licence rule then reports as not an SPDX
// expression. A rule judges the entries together, all of them required
// (ADR 0031), so a classifier with no identifier keeps the licence
// unknown unless another entry is refused outright. Category classifiers
// ("License :: OSI Approved") are skipped.
func FromPyPI(expression string, classifiers []string) []string {
	if e := strings.TrimSpace(expression); e != "" {
		return []string{e}
	}
	var out []string
	for _, c := range classifiers {
		c = strings.TrimSpace(c)
		if !strings.HasPrefix(c, "License ::") || slices.Contains(licenceCategories, c) {
			continue
		}
		if id := classifierIDs[c]; id != "" {
			c = id
		}
		if !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out
}

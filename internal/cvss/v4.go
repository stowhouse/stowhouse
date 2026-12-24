package cvss

import (
	"fmt"
	"math"
	"strings"
)

// levels4 are the values of every CVSS v4.0 metric that enters the score,
// most severe first, so that a value's index is its severity distance from
// the most severe one (specification section 8.2). SI and SA start with S
// (safety), which only their modified metrics MSI and MSA can take.
var levels4 = map[string]string{
	"AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA",
	"VC": "HLN", "VI": "HLN", "VA": "HLN",
	"SC": "HLN", "SI": "SHLN", "SA": "SHLN",
	"E": "APU", "CR": "HML", "IR": "HML", "AR": "HML",
}

// score4 scores the metrics of a v4.0 vector (specification section 8): the
// score of its MacroVector, less the mean, over the equivalence sets that
// have a lower MacroVector, of how far the vector is from the most severe
// one of its own.
func score4(s string) (float64, error) {
	m, err := parse(s, "AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")
	if err != nil {
		return 0, err
	}
	// lv is each metric's index in levels4, after its modified metric has
	// replaced it. An unstated E is the worst case A, and an unstated
	// requirement H.
	lv := make(map[string]int, len(levels4))
	for metric, values := range levels4 {
		v := m[metric]
		switch metric {
		case "E", "CR", "IR", "AR":
			if v == "" || v == "X" {
				v = values[:1]
			}
		case "SI", "SA":
			if v == "S" {
				return 0, fmt.Errorf("%w: %s:S", ErrInvalid, metric)
			}
			fallthrough
		default:
			if mv := m["M"+metric]; mv != "" && mv != "X" {
				v = mv
			}
		}
		i := strings.Index(values, v)
		if i < 0 || len(v) != 1 {
			return 0, fmt.Errorf("%w: %s:%s", ErrInvalid, metric, v)
		}
		lv[metric] = i
	}
	const none, noneSub = 2, 3 // the indexes of N in VC and SI
	if lv["VC"] == none && lv["VI"] == none && lv["VA"] == none && lv["SC"] == none && lv["SI"] == noneSub && lv["SA"] == noneSub {
		return 0, nil
	}

	// The MacroVector: the level of each equivalence set (section 8.1).
	eq1 := 1
	switch n := btoi(lv["AV"] == 0) + btoi(lv["PR"] == 0) + btoi(lv["UI"] == 0); {
	case n == 3:
		eq1 = 0
	case n == 0 || lv["AV"] == 3:
		eq1 = 2
	}
	eq2 := btoi(lv["AC"] != 0 || lv["AT"] != 0)
	eq3 := 2
	switch {
	case lv["VC"] == 0 && lv["VI"] == 0:
		eq3 = 0
	case lv["VC"] == 0 || lv["VI"] == 0 || lv["VA"] == 0:
		eq3 = 1
	}
	eq4 := 2
	switch {
	case lv["SI"] == 0 || lv["SA"] == 0:
		eq4 = 0
	case lv["SC"] == 0 || lv["SI"] == 1 || lv["SA"] == 1:
		eq4 = 1
	}
	eq5 := lv["E"]
	eq6 := btoi((lv["CR"] != 0 || lv["VC"] != 0) && (lv["IR"] != 0 || lv["VI"] != 0) && (lv["AR"] != 0 || lv["VA"] != 0))

	at := func(eq1, eq2, eq3, eq4, eq5, eq6 int) float64 {
		return float64(macroVectors[eq1*2+eq2][eq3][eq4][eq5][eq6]) / 10
	}
	score := at(eq1, eq2, eq3, eq4, eq5, eq6)
	var lost float64
	sets := 0
	// add counts one equivalence set: next is the score of the next lower
	// MacroVector, tops the most severe vectors of the set's level and
	// depth the number of steps the level spans.
	add := func(next float64, metrics []string, tops []string, depth int) {
		sets++
		lost += (score - next) * float64(distance(lv, metrics, tops)) / float64(depth)
	}
	if eq1 < 2 {
		add(at(eq1+1, eq2, eq3, eq4, eq5, eq6), []string{"AV", "PR", "UI"}, tops1[eq1], depth1[eq1])
	}
	if eq2 < 1 {
		add(at(eq1, eq2+1, eq3, eq4, eq5, eq6), []string{"AC", "AT"}, tops2[eq2], depth2[eq2])
	}
	if eq4 < 2 {
		add(at(eq1, eq2, eq3, eq4+1, eq5, eq6), []string{"SC", "SI", "SA"}, tops4[eq4], depth4[eq4])
	}
	if eq5 < 2 {
		sets++ // E is the set's one metric, so the distance is always 0.
	}
	if eq3 < 2 {
		// EQ3 and EQ6 depend on each other and count as one set.
		var next float64
		switch {
		case eq6 == 1:
			next = at(eq1, eq2, eq3+1, eq4, eq5, eq6)
		case eq3 == 1:
			next = at(eq1, eq2, eq3, eq4, eq5, 1)
		default:
			next = max(at(eq1, eq2, 0, eq4, eq5, 1), at(eq1, eq2, 1, eq4, eq5, 0))
		}
		add(next, []string{"VC", "VI", "VA", "CR", "IR", "AR"}, tops36[eq3][eq6], depth36[eq3][eq6])
	}
	if sets > 0 {
		score -= lost / float64(sets)
	}
	return math.Round(max(0, min(score, 10))*10) / 10, nil
}

// distance is the severity distance of lv from the first of tops that is at
// least as severe in every metric.
func distance(lv map[string]int, metrics, tops []string) int {
next:
	for _, top := range tops {
		sum := 0
		for i, metric := range metrics {
			d := lv[metric] - strings.IndexByte(levels4[metric], top[i])
			if d < 0 {
				continue next
			}
			sum += d
		}
		return sum
	}
	return 0
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// The most severe vectors of each equivalence set level (specification
// tables 24 to 30), as the values of the set's metrics in the order score4
// names them, and the number of severity steps each level spans.
var (
	tops1   = [][]string{{"NNN"}, {"ANN", "NLN", "NNP"}}
	depth1  = []int{1, 4}
	tops2   = [][]string{{"LN"}}
	depth2  = []int{1}
	tops4   = [][]string{{"HSS"}, {"HHH"}}
	depth4  = []int{6, 5}
	tops36  = [2][2][]string{{{"HHHHHH"}, {"HHLMMH", "HHHMMM"}}, {{"LHHHHH", "HLHHHH"}, {"HLHMHM", "HLLMHH", "LHHHMM", "LHLHMH", "LLHHHM"}}}
	depth36 = [2][2]int{{7, 6}, {8, 8}}
)

// macroVectors are the scores of the MacroVectors in tenths, as FIRST
// publishes them with its calculator
// (https://github.com/FIRSTdotorg/cvss-v4-calculator, cvss_lookup.js). They
// were transcribed from the copy in github.com/pandatix/go-cvss, which is
// under the MIT licence (LICENSE.go-cvss). The table is indexed by [2*EQ1+EQ2][EQ3][EQ4][EQ5][EQ6]. EQ3 2 with EQ6 0 cannot occur
// and holds 0.
var macroVectors = [6][3][3][3][2]uint8{
	{ // EQ1 0, EQ2 0
		{{{100, 99}, {98, 95}, {95, 92}}, {{100, 96}, {93, 87}, {91, 81}}, {{93, 90}, {89, 80}, {81, 68}}},
		{{{98, 95}, {95, 92}, {90, 84}}, {{93, 92}, {89, 81}, {81, 65}}, {{88, 80}, {78, 70}, {69, 48}}},
		{{{0, 92}, {0, 82}, {0, 72}}, {{0, 79}, {0, 69}, {0, 50}}, {{0, 69}, {0, 55}, {0, 27}}},
	},
	{ // EQ1 0, EQ2 1
		{{{99, 97}, {95, 92}, {92, 85}}, {{95, 91}, {90, 83}, {84, 71}}, {{92, 81}, {82, 71}, {72, 53}}},
		{{{95, 93}, {92, 85}, {85, 73}}, {{92, 82}, {80, 72}, {70, 59}}, {{84, 70}, {71, 52}, {50, 30}}},
		{{{0, 86}, {0, 75}, {0, 52}}, {{0, 71}, {0, 52}, {0, 29}}, {{0, 63}, {0, 29}, {0, 17}}},
	},
	{ // EQ1 1, EQ2 0
		{{{98, 95}, {94, 87}, {91, 81}}, {{94, 89}, {86, 74}, {77, 64}}, {{87, 75}, {74, 63}, {63, 49}}},
		{{{94, 89}, {88, 77}, {76, 67}}, {{86, 76}, {74, 58}, {59, 50}}, {{72, 57}, {57, 52}, {52, 25}}},
		{{{0, 83}, {0, 70}, {0, 54}}, {{0, 65}, {0, 58}, {0, 26}}, {{0, 53}, {0, 21}, {0, 13}}},
	},
	{ // EQ1 1, EQ2 1
		{{{95, 90}, {88, 76}, {76, 70}}, {{90, 77}, {75, 62}, {61, 53}}, {{77, 66}, {68, 59}, {52, 30}}},
		{{{89, 78}, {76, 67}, {62, 58}}, {{74, 59}, {57, 57}, {47, 23}}, {{61, 52}, {57, 29}, {24, 16}}},
		{{{0, 71}, {0, 59}, {0, 30}}, {{0, 58}, {0, 26}, {0, 15}}, {{0, 23}, {0, 13}, {0, 6}}},
	},
	{ // EQ1 2, EQ2 0
		{{{93, 87}, {86, 72}, {75, 58}}, {{86, 74}, {74, 61}, {56, 34}}, {{70, 54}, {52, 40}, {40, 22}}},
		{{{85, 75}, {74, 55}, {62, 51}}, {{72, 57}, {55, 41}, {46, 19}}, {{53, 36}, {34, 19}, {19, 8}}},
		{{{0, 64}, {0, 51}, {0, 20}}, {{0, 47}, {0, 21}, {0, 11}}, {{0, 24}, {0, 9}, {0, 4}}},
	},
	{ // EQ1 2, EQ2 1
		{{{88, 75}, {73, 53}, {60, 50}}, {{73, 55}, {59, 40}, {41, 20}}, {{54, 43}, {45, 22}, {20, 11}}},
		{{{75, 55}, {58, 45}, {40, 21}}, {{61, 51}, {48, 18}, {20, 9}}, {{46, 18}, {17, 7}, {8, 2}}},
		{{{0, 53}, {0, 24}, {0, 14}}, {{0, 24}, {0, 12}, {0, 5}}, {{0, 10}, {0, 3}, {0, 1}}},
	},
}

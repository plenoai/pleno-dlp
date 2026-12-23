package builtin

import (
	"bytes"
	"strings"
	"unicode/utf8"
)

// japaneseSurnames gates "私は…です", where the copula alone cannot tell a name
// from an ordinary predicate. The list favors common surnames; it is not complete.
var japaneseSurnames = func() map[string]struct{} {
	surnames := make(map[string]struct{})
	for _, surname := range strings.Fields(`
佐藤 鈴木 高橋 田中 伊藤 渡辺 渡邊 渡邉 渡部 山本 中村 小林 加藤 吉田 山田 佐々木 山口 松本 井上 木村
斎藤 斉藤 齋藤 齊藤 清水 山崎 山﨑 池田 橋本 阿部 安部 安倍 石川 山下 中島 中嶋 石井 小川 前田 岡田
長谷川 藤田 後藤 近藤 村上 遠藤 青木 坂本 福田 太田 西村 藤井 金子 岡本 藤原 三浦 中野 中川 原田 松田
竹内 小野 田村 中山 和田 石田 森田 上田 内田 柴田 酒井 宮崎 横山 高木 安藤 宮本 大野 小島 工藤 谷口
今井 高田 増田 丸山 杉山 村田 大塚 新井 荒井 小山 平野 藤本 河野 上野 野口 武田 松井 千葉 菅原 岩崎
久保 木下 佐野 野村 松尾 菊地 菊池 杉本 市川 古川 大西 島田 水野 桜井 櫻井 高野 吉川 山内 西田 飯田
西川 小松 北村 安田 五十嵐 川口 平田 関口 中田 久保田 東 服部 川崎 岩田 土屋 福島 本田 辻 樋口 秋山
田口 永井 山中 中西 吉村 川上 石原 大橋 松岡 馬場 浅野 荒木 大久保 野田 小沢 小澤 田辺 熊谷 松村
黒田 尾崎 永田 川村 望月 堀 田島 内藤 松原 菅野 荒川 大石 岡崎 小池 岡村 篠原 片山 早川 吉岡 平井
小田 広瀬 廣瀬 松下 大島 横田 栗原 富田 三宅 石橋 宮田 矢野 福井 高山 小西 成田 八木 須藤 大谷 桑原
沢田 澤田 津田 黒木 堀内 浜田 濱田 川田 星野 関 西山 河合 川合 川島 大川 上原 児玉 大森 菊田 榎本
滝沢 瀧澤 柳沢 柳澤 古賀 吉野 江口 飯塚 中原 青山 白石 大山 根本 根岸 牧野 松浦 小泉 西尾 森本 森下
森山 吉原 今村 宮川 宮下 岩本 奥村 杉浦 村山 田代 堀田 堀江 戸田 川端 南 神田 坂口 坂井 稲垣 稲葉
須田 三上 三好 水谷 本間 本多 落合 相川 相沢 相澤 岸本 岸田 植田 植木 河村 河原 河田 塚本 塚田 徳永
福永 福本 長田 永野 長野 長尾 平山 平松 平川 新田 金井 金田 大田 大友 大内 大木 大沢 大澤 大竹 大場
竹田 竹中 竹下 武藤 武井 村井 村松 村瀬 堤 黒川 黒沢 黒澤 比嘉 金城 宮城 玉城 仲村 島袋 新垣 山城
江頭 江藤 江川 井口 井手 古田 田原 田上 田畑 田端 角田 志村 篠田 篠崎 細川 細田 藤沢 藤澤 藤岡 藤川
藤村 藤野 藤森 石塚 石黒 石山 石崎 岩井 岩瀬 岩下 岡部 岡野 岡山 小倉 小原 小笠原 小野寺 小柳 尾形
緒方 中井 中尾 中沢 中澤 中谷 中本 梅田 梅原 梅津 白井 白川 飯島 飯野 市原 臼井 甲斐 柏木 片岡 神谷
神山 川本 川原 菅 北川 北野 木内 久野 栗田 桑田 佐久間 佐伯 坂田 笹川 下田 下村 庄司 杉田 杉原 鈴村
関根 高井 高島 高嶋 高瀬 高村 高松 高見 滝川 滝口 立花 谷川 土井 土田 寺田 戸塚 富永 冨田 冨永 豊田
内海 長沢 長岡 西岡 西野 西本 野崎 野沢 野澤 野中 橋口 橋爪 畠山 花田 浜口 林 原 原口 春日 日高 平岡 深沢
福岡 福原 古谷 細谷 堀口 前川 町田 松永 松崎 松川 松野 松山 丸田 三木 水田 溝口 宮沢 宮澤 宮内 宮原
向井 森 森川 森岡 門脇 安井 柳田 矢島 山岸 山根 山村 山川 山岡 湯浅 横井 吉井 吉本 吉沢 米田 若林 和泉
`) {
		surnames[surname] = struct{}{}
	}
	return surnames
}()

// followsJapaneseFirstPerson reports whether left ends in a first-person
// subject such as 私は or 私、.
func followsJapaneseFirstPerson(left []byte) bool {
	left = bytes.TrimRight(left, nameOpen)
	subject, found := bytes.CutSuffix(left, []byte("は"))
	if !found {
		subject, found = bytes.CutSuffix(left, []byte("、"))
	}
	return found && bytesHaveSuffix(bytes.TrimRight(subject, nameFieldEnd), "私", "わたし", "僕", "俺", "当方")
}

// startsWithJapaneseSurname reports whether candidate is a listed surname,
// alone or followed by a plausible given name.
func startsWithJapaneseSurname(candidate []byte) bool {
	if end := bytes.IndexAny(candidate, nameSpace); end > 0 {
		_, found := japaneseSurnames[string(candidate[:end])]
		return found && plausibleJapaneseGivenName(trimNameSpace(candidate[end:]))
	}
	for end, count := 0, 0; end < len(candidate) && count < 3; count++ {
		_, width := utf8.DecodeRune(candidate[end:])
		end += width
		// One-character surnames start too many ordinary compounds (林業, 南側).
		if count == 0 && end < len(candidate) {
			continue
		}
		if _, found := japaneseSurnames[string(candidate[:end])]; found && plausibleJapaneseGivenName(candidate[end:]) {
			return true
		}
	}
	return false
}

// plausibleJapaneseGivenName rejects what follows a surname that is really a
// place or a person being described: 山口出身, 福島県民, 田中推し.
func plausibleJapaneseGivenName(rest []byte) bool {
	return utf8.RuneCount(rest) <= 5 && !excludedJapaneseSelfPredicate(rest) &&
		!bytesHaveSuffix(rest, "出身", "在住", "育ち", "生まれ", "住まい", "住み", "勤務", "在勤", "滞在", "経由", "行き",
			"担当", "推し", "ファン", "似", "派", "家", "側", "組", "県", "市", "区", "町", "村", "駅", "民", "店", "城",
			"社長", "会長", "店長", "係長", "院長", "校長", "夫人", "本人", "以外", "希望", "方面", "支持", "同様")
}

// excludedJapaneseSelfPredicate lists ordinary predicates of a first-person
// sentence, for cues that accept names outside the surname list.
func excludedJapaneseSelfPredicate(candidate []byte) bool {
	switch string(candidate) {
	case "学生", "大学生", "高校生", "中学生", "小学生", "留学生", "新人", "新入社員", "社員", "会社員", "正社員", "公務員",
		"教師", "教員", "医師", "医者", "看護師", "弁護士", "主婦", "主夫", "無職", "独身", "既婚", "日本人", "外国人",
		"社会人", "初心者", "素人", "店長", "社長", "部長", "課長", "係長", "主任", "幹事", "男性", "女性", "大人", "子供",
		"元気", "健康", "病気", "平気", "大丈夫", "無事", "幸せ", "不幸", "満足", "不満", "不安", "心配", "安心",
		"残念", "無理", "賛成", "反対", "同意", "同感", "同じ", "無関係", "多忙", "暇", "苦手", "得意", "好き", "大好き",
		"嫌い", "必要", "不要", "欠席", "出席", "参加", "不参加", "休み", "在宅", "出張", "初めて", "一人", "最後", "最初":
		return true
	}
	return false
}

package rules

// Text is a rule's title and rationale in one language.
type Text struct {
	Title     string
	Rationale string
}

// arabic returns each rule's title and rationale in Arabic, in plain words, with
// the same meaning as its English Title and Rationale (which stay the
// rule's own). Rule IDs, ARNs and actions stay as they are. The one source
// of the rules' Arabic: the template explanation, the page's rules and
// rule titles, and the HTML and Markdown reports with --lang ar.
func arabic() map[string]Text {
	return map[string]Text{
		"DARB-PATH-001": {
			"حمل عمل يستطيع قراءة بيانات حساسة",
			"حمل عمل مكشوف يصل إلى بيانات حساسة عبر الهوية التي يعمل بها (IRSA أو Pod Identity أو سلسلة أدوار أو دور العقدة). من يخترق حمل العمل يصل إلى البيانات.",
		},
		"DARB-PATH-002": {
			"تصعيد صلاحيات يصل إلى بيانات حساسة",
			"الطريق إلى البيانات يمر بصلاحية تسمح بالتصعيد، مثل iam:PassRole إلى خدمة حوسبة أو إنشاء pod بحساب خدمة آخر. صلاحيات تبدو بسيطة وحدها تصل إلى البيانات.",
		},
		"DARB-PATH-003": {
			"بيانات حساسة يقرؤها أي أحد",
			"سياسة المورد تسمح لأي أحد بالقراءة، وحظر الوصول العام لا يوقفها. أي شخص على الإنترنت يستطيع قراءة البيانات.",
		},
		"DARB-POST-001": {
			"سياسة ثقة IRSA تقبل أي حساب خدمة",
			"سياسة الثقة تسمح بـ sts:AssumeRoleWithWebIdentity لحساب خدمة لم تُكتب له (حرف بدل في :sub، أو :aud وحده). أي pod في الكلستر، أو في مساحة أسماء، يحصل على رمز STS يستطيع تولي الدور.",
		},
		"DARB-POST-002": {
			"مجموعة العقد تسمح بـ IMDSv1",
			"IMDSv1 يجيب أي طلب من أي pod، فمفاتيح دور العقدة على بُعد طلب HTTP واحد.",
		},
		"DARB-POST-003": {
			"حاوية تعمل بامتيازات كاملة (privileged)",
			"الحاوية ذات الامتيازات الكاملة هي فعلياً root على الخادم: تصل إلى مفاتيح العقدة وإلى كل pod عليها.",
		},
		"DARB-POST-004": {
			"رمز حساب الخدمة مركَّب في حمل عمل لحسابه صلاحيات RBAC",
			"الرمز يعطي أي أحد داخل الـ pod صلاحيات حساب الخدمة في Kubernetes. ركّبه فقط حيث يحتاج حمل العمل إلى استدعاء الـ API.",
		},
		"DARB-POST-005": {
			"حظر الوصول العام معطّل على bucket حساس",
			"مع تعطيل restrict_public_buckets تسري أي سياسة bucket عامة: تعديل واحد على السياسة يجعل البيانات عامة.",
		},
		"DARB-POST-006": {
			"تدوير مفتاح KMS معطّل",
			"بلا تدوير تلقائي لا تتغير مادة المفتاح المُدار من العميل أبداً، فإن تسربت يبقى أثر التسرب قائماً.",
		},
		"DARB-POST-007": {
			"مساحة أسماء بلا NetworkPolicy تمنع الوارد افتراضياً",
			"بلا منع افتراضي يقبل كل pod الاتصال من كل pod آخر، فاختراق pod واحد يصل إلى الجميع.",
		},
		"DARB-POST-008": {
			"إجراء حساس ممنوح على كل الموارد أو لكل الجهات",
			"إجراء حساس (مثل kms:Decrypt أو sts:AssumeRole أو s3:GetObject) ممنوح على \"*\" أو للجهة \"*\": أي مفتاح أو دور أو bucket أو سر جديد يصبح في المتناول لحظة إنشائه. إصلاح مسار واحد لا يزيل هذه الصلاحية، لذلك تبقى هذه النتيجة ظاهرة.",
		},
		"DARB-POST-009": {
			"للمستخدم الجذر مفاتيح وصول فعّالة",
			"مفتاح وصول المستخدم الجذر يستطيع فعل أي شيء في الحساب ولا تقيّده أي سياسة IAM. احذفه واستخدم الأدوار، كما توصي AWS.",
		},
		"DARB-POST-010": {
			"حظر الوصول العام في S3 معطّل على مستوى الحساب",
			"مع تعطيل إعدادات الحساب الأربعة، لا يبقى بين سياسة عامة أو ACL عامة والإنترنت إلا إعدادات كل bucket وحده، ومن يستطيع تغييرها يستطيع جعله عاماً.",
		},
		"DARB-POST-011": {
			"حمل عمل يستخدم شبكة العقدة (hostNetwork)",
			"مع hostNetwork يشارك الـ pod شبكة العقدة: يصل إلى خدمة بيانات المثيل (IMDS) حتى حين يمنع حد القفزات الـ pods العادية، ويرى منافذ العقدة وحركتها، ولا تنطبق عليه NetworkPolicy.",
		},
		"DARB-POST-012": {
			"حساب خدمة مربوط بـ cluster-admin",
			"ربط ClusterRoleBinding يعطي حساب الخدمة كل الأفعال على كل الموارد في الكلستر: من يحصل على رمزه، من pod يركّبه أو من Secret للرمز، يسيطر على الكلستر وأسراره وهوية كل حمل عمل فيه.",
		},
		"DARB-POST-015": {
			"هوية IAM مديرة للكلستر في Kubernetes",
			"دور أو مستخدم IAM مربوط بمجموعة system:masters في aws-auth، أو يملك سياسة الوصول AmazonEKSClusterAdminPolicy على كامل الكلستر، أو مربوط بمجموعة لها كل الأفعال على كل الموارد: من يستطيع التصرف بهذه الهوية في AWS يسيطر على الكلستر وأسراره وهوية كل حمل عمل فيه.",
		},
		"DARB-POST-014": {
			"نقطة دخول تستطيع حذف بيانات حساسة",
			"هوية تصل إليها نقطة دخول تستطيع حذف البيانات (s3:DeleteObject على كل الكائنات، أو secretsmanager:DeleteSecret، أو ssm:DeleteParameter): اختراق نقطة الدخول يُتلف البيانات، وهو سيناريو برامج الفدية، حتى دون قراءتها. ومن دون Versioning أو Object Lock في S3 لا تُستعاد الكائنات المحذوفة.",
		},
		"DARB-POST-013": {
			"نقطة دخول تصل إلى مدير في AWS",
			"دور أو مستخدم IAM يسمح بكل الإجراءات على كل الموارد، بلا حدود صلاحيات، يمكن الوصول إليه من نقطة دخول (هوية حمل عمل، سلسلة أدوار، تصعيد أو مفاتيح مسربة): اختراق نقطة الدخول يعني السيطرة على الحساب، سواء وُجدت بيانات حساسة أم لا.",
		},
	}
}

// In returns m's title and rationale in lang: "ar" for Arabic, anything
// else (or a rule with no Arabic) for English.
func (m *Meta) In(lang string) Text {
	if lang == "ar" {
		if t, ok := arabic()[m.ID]; ok {
			return t
		}
	}
	return Text{Title: m.Title, Rationale: m.Rationale}
}

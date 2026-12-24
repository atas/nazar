package daemon

// The wording tests name each kind's remedy by a short name; production
// code calls vaultWords.remedy with the kind.

func (w vaultWords) k8sCARemedy(name string) string { return w.remedy(&k8sKind.item, name) }
func (w vaultWords) awsCARemedy(name string) string { return w.remedy(&awsKind.item, name) }

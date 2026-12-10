package client

import "vpskit/internal/model"

func SubscriptionURLs(s *model.State) map[string]string {
	base := model.SubscriptionBaseURL(s)
	if base == "" {
		return nil
	}
	return map[string]string{
		"sing-box": base + "sing-box.json",
		"Mihomo":   base + "mihomo.yaml",
		"Base64":   base + "base64",
		"URI":      base + "links.txt",
	}
}

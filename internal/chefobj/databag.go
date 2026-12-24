package chefobj

import "github.com/cinc-project/cinc-server-ng/internal/chefjson"

// UnwrapDataBagItem returns the fields of a data bag item, the form it is
// stored in. Chef::DataBagItem#to_json nests them under raw_data beside its
// class metadata, which chef_data_bag_item:unwrap_item drops. An item that
// merely has a raw_data field (no Chef::DataBagItem json_class) is returned as
// it is.
func UnwrapDataBagItem(raw []byte) []byte {
	if class, _ := chefjson.String(raw, "json_class"); class != "Chef::DataBagItem" {
		return raw
	}
	tree, err := chefjson.Parse(raw)
	if err != nil {
		return raw
	}
	obj, ok := tree.(*chefjson.Object)
	if !ok {
		return raw
	}
	inner, _ := obj.Get("raw_data")
	fields, ok := inner.(*chefjson.Object)
	if !ok {
		return raw
	}
	return chefjson.Marshal(fields)
}

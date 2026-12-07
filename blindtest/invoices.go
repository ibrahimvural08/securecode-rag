// Fatura API'si
package main

import (
	"database/sql"
	"encoding/json"
	"net/http"
)

type Invoice struct {
	ID      int     `json:"id"`
	OwnerID int     `json:"owner_id"`
	Amount  float64 `json:"amount"`
}

var db *sql.DB

func currentUserID(r *http.Request) int {
	return r.Context().Value("uid").(int)
}

func getInvoice(w http.ResponseWriter, r *http.Request) {
	_ = currentUserID(r)
	id := r.URL.Query().Get("id")
	var inv Invoice
	err := db.QueryRow("SELECT id, owner_id, amount FROM invoices WHERE id = $1", id).
		Scan(&inv.ID, &inv.OwnerID, &inv.Amount)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	json.NewEncoder(w).Encode(inv)
}

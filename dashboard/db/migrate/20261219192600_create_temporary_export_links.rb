class CreateTemporaryExportLinks < ActiveRecord::Migration[8.1]
  def change
    create_table :temporary_export_links do |t|
      t.references :user, null: false, foreign_key: { on_delete: :cascade }
      t.string :token_digest, null: false
      t.string :dataset, null: false
      t.text :query_params, null: false, default: "{}"
      t.datetime :expires_at, null: false
      t.integer :download_count, null: false, default: 0
      t.datetime :last_downloaded_at

      t.timestamps
    end

    add_index :temporary_export_links, :token_digest, unique: true
    add_index :temporary_export_links, :expires_at
  end
end

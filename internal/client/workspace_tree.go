// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of K9s

package client

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"github.com/derailed/k9s/internal/slogs"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	restclient "k8s.io/client-go/rest"
)

const (
	maxTreeDepth  = 10
	defaultRootWS = "root"
)

// WorkspaceNode represents a node in the workspace tree.
type WorkspaceNode struct {
	Name     string           // Short name (e.g., "orgs")
	Path     string           // Full path (e.g., "root:orgs")
	Children []*WorkspaceNode // Child workspaces
}

// WorkspaceTree caches the KCP workspace hierarchy for fast suggestions.
type WorkspaceTree struct {
	root       *WorkspaceNode
	mx         sync.RWMutex
	loading    bool
	loaded     bool
	baseConfig *restclient.Config
	log        *slog.Logger
}

// NewWorkspaceTree creates a new workspace tree.
func NewWorkspaceTree(cfg *restclient.Config, log *slog.Logger) *WorkspaceTree {
	return &WorkspaceTree{
		baseConfig: cfg,
		log:        log.With(slogs.Subsys, "workspace-tree"),
	}
}

// StartLoading begins loading the workspace tree in the background.
func (t *WorkspaceTree) StartLoading(ctx context.Context) {
	t.mx.Lock()
	if t.loading || t.loaded {
		t.mx.Unlock()
		return
	}
	t.loading = true
	t.mx.Unlock()

	go func() {
		if err := t.load(ctx); err != nil {
			t.log.Debug("Failed to load workspace tree", slogs.Error, err)
		}
	}()
}

// ChildrenAt returns the child workspace names at the given path.
// Returns nil if path not found or tree not loaded.
// An empty path means current workspace (root of the tree).
func (t *WorkspaceTree) ChildrenAt(path string) []string {
	t.mx.RLock()
	defer t.mx.RUnlock()

	if t.root == nil {
		return nil
	}

	node := t.findNode(path)
	if node == nil {
		return nil
	}

	children := make([]string, 0, len(node.Children))
	for _, child := range node.Children {
		children = append(children, child.Name)
	}
	return children
}

// Invalidate clears the tree and marks it for reload.
func (t *WorkspaceTree) Invalidate() {
	t.mx.Lock()
	defer t.mx.Unlock()
	t.root = nil
	t.loaded = false
	t.loading = false
}

// IsLoaded returns true if the tree has been loaded.
func (t *WorkspaceTree) IsLoaded() bool {
	t.mx.RLock()
	defer t.mx.RUnlock()
	return t.loaded
}

func (t *WorkspaceTree) findNode(path string) *WorkspaceNode {
	if path == "" || path == defaultRootWS {
		return t.root
	}

	// Normalize path - remove leading colon if present
	path = strings.TrimPrefix(path, ":")
	segments := strings.Split(path, ":")

	current := t.root
	for _, seg := range segments {
		if current == nil {
			return nil
		}
		if current.Name == seg {
			continue // Already at this level
		}
		found := false
		for _, child := range current.Children {
			if child.Name == seg {
				current = child
				found = true
				break
			}
		}
		if !found {
			return nil
		}
	}
	return current
}

func (t *WorkspaceTree) load(ctx context.Context) error {
	// Extract root workspace name from current URL
	rootPath := t.extractRootPath()

	root := &WorkspaceNode{
		Name: rootPath,
		Path: rootPath,
	}

	// Recursively load children
	if err := t.loadChildren(ctx, root, 0); err != nil {
		return err
	}

	t.mx.Lock()
	t.root = root
	t.loaded = true
	t.loading = false
	t.mx.Unlock()

	t.log.Debug("Workspace tree loaded", slogs.Name, rootPath)
	return nil
}

func (t *WorkspaceTree) extractRootPath() string {
	if t.baseConfig == nil {
		return defaultRootWS
	}

	// Extract workspace path from server URL
	idx := strings.Index(t.baseConfig.Host, "/clusters/")
	if idx == -1 {
		return defaultRootWS
	}

	path := t.baseConfig.Host[idx+len("/clusters/"):]
	// Strip any trailing path components after workspace
	if slashIdx := strings.Index(path, "/"); slashIdx != -1 {
		path = path[:slashIdx]
	}

	// Get root workspace (first segment)
	segments := strings.Split(path, ":")
	if len(segments) > 0 {
		return segments[0]
	}
	return defaultRootWS
}

func (t *WorkspaceTree) loadChildren(ctx context.Context, node *WorkspaceNode, depth int) error {
	if depth >= maxTreeDepth {
		return nil
	}

	workspaces, err := t.listWorkspacesAt(ctx, node.Path)
	if err != nil {
		return err
	}

	for _, ws := range workspaces {
		childPath := node.Path + ":" + ws
		child := &WorkspaceNode{
			Name: ws,
			Path: childPath,
		}
		node.Children = append(node.Children, child)

		// Recursively load children (ignore errors for children)
		_ = t.loadChildren(ctx, child, depth+1)
	}
	return nil
}

func (t *WorkspaceTree) listWorkspacesAt(ctx context.Context, workspacePath string) ([]string, error) {
	targetConfig := restclient.CopyConfig(t.baseConfig)
	targetConfig.Host = buildServerURLForPath(t.baseConfig.Host, workspacePath)

	dynClient, err := dynamic.NewForConfig(targetConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create dynamic client: %w", err)
	}

	gvr := schema.GroupVersionResource{
		Group:    "tenancy.kcp.io",
		Version:  "v1alpha1",
		Resource: "workspaces",
	}

	list, err := dynClient.Resource(gvr).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}

	workspaces := make([]string, 0, len(list.Items))
	for _, item := range list.Items {
		workspaces = append(workspaces, item.GetName())
	}
	return workspaces, nil
}

// buildServerURLForPath constructs the server URL for a workspace path.
func buildServerURLForPath(baseHost, workspacePath string) string {
	idx := strings.Index(baseHost, "/clusters/")
	if idx == -1 {
		return baseHost + "/clusters/" + workspacePath
	}
	return baseHost[:idx] + "/clusters/" + workspacePath
}
